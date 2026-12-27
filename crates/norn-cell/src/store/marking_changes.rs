use std::collections::{BTreeMap, BTreeSet};

use super::{HostStore, InstalledDefinitionSet};
use crate::engine::{SqlEngine, SqlValue, params};
use crate::error::CellError;
use crate::model::{Model, ModelDefinitionSnapshot};
use crate::read::{HostReader, to_i64, to_u64};
use crate::system::{FACT_VALUES, LINK_VERSIONS, MARKING_OCCURRENCE, VERSIONS};
use norn_checker::v2_ext::value_flows::{CopiedMarking, MarkedPlace, ValueFlows};
use norn_ir::{ArtifactEnvelope, MarkingId};
use norn_projections::sqlite_ddl::{
    ID_COLUMN, SOURCE_COLUMN, TARGET_COLUMN, TYPE_COLUMN, WORLD_COLUMN, quote_identifier,
};

pub const MOST_LINKS_COUNTED: u64 = 1_000_000;

pub(super) fn marked_after_saving<E: SqlEngine>(
    engine: &E,
    previous: &Model,
    candidate: &Model,
) -> Result<BTreeSet<String>, CellError> {
    let mut found = BTreeSet::new();
    for object in candidate.object_types() {
        let name = object.name.as_str();
        let held = if previous.has_type(name) {
            previous.definition_markings(name)?
        } else {
            BTreeMap::new()
        };
        let gains = candidate
            .definition_markings(name)?
            .iter()
            .any(|(place, markings)| {
                let held = held.get(place).map_or_default(Vec::as_slice);
                markings.iter().any(|marking| !held.contains(marking))
            });
        if gains && ever_saved(engine, candidate, name)? {
            found.insert(name.to_owned());
        }
    }
    Ok(found)
}

fn ever_saved<E: SqlEngine>(
    engine: &E,
    model: &Model,
    object_type: &str,
) -> Result<bool, CellError> {
    let root = crate::history_selection::storage_root(object_type, model.chain(object_type)?)
        .ok_or_else(|| CellError::UnknownObjectType(object_type.to_owned()))?;
    Ok(engine
        .query_optional(
            &format!(
                r#"WITH RECURSIVE held(world) AS (
                    SELECT MIN(world) FROM "{VERSIONS}"
                    UNION ALL SELECT (SELECT MIN(world) FROM "{VERSIONS}" WHERE world > held.world)
                    FROM held WHERE held.world IS NOT NULL)
                SELECT 1 FROM held CROSS JOIN "{FACT_VALUES}" AS fv ON fv.world = held.world
                    AND fv.root_type = ?1
                WHERE fv.object_type = ?2 LIMIT 1"#
            ),
            params![root, object_type],
            |row| row.get::<i64>(0),
        )?
        .is_some())
}

fn first_saved<E: SqlEngine>(
    engine: &E,
    model: &Model,
    object_type: &str,
) -> Result<Option<u64>, CellError> {
    let root = crate::history_selection::storage_root(object_type, model.chain(object_type)?)
        .ok_or_else(|| CellError::UnknownObjectType(object_type.to_owned()))?;
    let first: Option<i64> = engine.query_row(
        &format!(
            r#"WITH RECURSIVE held(world) AS (
                SELECT MIN(world) FROM "{VERSIONS}"
                UNION ALL SELECT (SELECT MIN(world) FROM "{VERSIONS}" WHERE world > held.world)
                FROM held WHERE held.world IS NOT NULL)
            SELECT MIN(fv.commit_seq) FROM held CROSS JOIN "{FACT_VALUES}" AS fv
                ON fv.world = held.world AND fv.root_type = ?1
            WHERE fv.object_type = ?2"#
        ),
        params![root, object_type],
        |row| row.get(0),
    )?;
    first.map(|seq| to_u64(seq, "commit_seq")).transpose()
}

#[derive(Debug, Default)]
struct Lost {
    stated: BTreeMap<DroppedMarking, u64>,
    loose: BTreeMap<DroppedMarking, u64>,
}

impl Lost {
    fn note(
        &mut self,
        before: &Model,
        (candidate, now): (&Model, &BTreeMap<&str, BTreeMap<String, Vec<String>>>),
        until: u64,
    ) -> Result<(), CellError> {
        for (&name, now) in now {
            if !before.has_type(name) {
                continue;
            }
            let whole = before.object_markings(name)?;
            let kept_whole = now.get(MARKING_OCCURRENCE).map_or_default(Vec::as_slice);
            for (place, markings) in before.definition_markings(name)? {
                let kept = now.get(&place).map_or_default(Vec::as_slice);
                for marking in markings {
                    let loose = before.is_loose_marking(name, &place, &marking);
                    let holds = |place: &str, kept: &[String]| {
                        kept.contains(&marking)
                            && (loose || !candidate.is_loose_marking(name, place, &marking))
                    };
                    if holds(&place, kept) || holds(MARKING_OCCURRENCE, kept_whole) {
                        continue;
                    }
                    let named_by_the_type = place != MARKING_OCCURRENCE
                        && whole.contains(&marking)
                        && (loose || !before.is_loose_marking(name, MARKING_OCCURRENCE, &marking));
                    if named_by_the_type {
                        continue;
                    }
                    let found = if loose {
                        &mut self.loose
                    } else {
                        &mut self.stated
                    };
                    found
                        .entry(DroppedMarking {
                            object_type: name.to_owned(),
                            property: (place != MARKING_OCCURRENCE).then(|| place.clone()),
                            marking,
                        })
                        .or_insert(until);
                }
            }
        }
        Ok(())
    }

    fn with_records<E: SqlEngine>(
        mut self,
        engine: &E,
        candidate: &Model,
    ) -> Result<Self, CellError> {
        let places = self.stated.keys().chain(self.loose.keys());
        let types: BTreeSet<String> = places.map(|found| found.object_type.clone()).collect();
        let first = types
            .into_iter()
            .map(|name| {
                let saved = first_saved(engine, candidate, &name)?;
                Ok((name, saved))
            })
            .collect::<Result<BTreeMap<_, _>, CellError>>()?;
        let saved_until = |found: &DroppedMarking, until: &mut u64| {
            let saved = first.get(&found.object_type).copied().flatten();
            saved.is_some_and(|seq| seq < *until)
        };
        self.stated.retain(saved_until);
        self.loose.retain(saved_until);
        self.loose
            .retain(|found, _| !self.stated.contains_key(found));
        Ok(self)
    }
}

fn lost_markings<E: SqlEngine>(
    engine: &E,
    candidate: &Model,
    names: &BTreeSet<&str>,
    without: Option<&str>,
) -> Result<Lost, CellError> {
    let mut lost = Lost::default();
    if names.is_empty() {
        return Ok(lost);
    }
    let now = names
        .iter()
        .map(|&name| Ok((name, candidate.definition_markings(name)?)))
        .collect::<Result<BTreeMap<_, _>, CellError>>()?;
    let holds = |snapshot: &ModelDefinitionSnapshot| {
        let mut types = snapshot.object_types.iter();
        types.any(|object| names.contains(object.name.as_str()))
    };
    let mut without: BTreeSet<String> = without.map(str::to_owned).into_iter().collect();
    let mut until = u64::MAX;
    let versions = HostReader::new(engine, candidate).installed_definition_versions()?;
    for installed in versions.into_iter().rev() {
        if !without.contains(&installed.ddl_hash) {
            let install = crate::export_journal::read_record(engine, installed.commit_seq)?
                .and_then(|record| record.definition_install)
                .ok_or_else(|| CellError::LedgerCorrupt {
                    seq: installed.commit_seq,
                    reason: "installed definitions version has no typed export record".to_owned(),
                })?;
            if holds(&install.model) {
                lost.note(
                    &Model::from_retained_install(&install)?,
                    (candidate, &now),
                    until,
                )?;
            } else {
                without.insert(installed.ddl_hash);
            }
        }
        until = installed.commit_seq;
    }
    if until > 1
        && let Some(record) = crate::export_journal::read_record(engine, 1)?
        && let Some(initial) = record.initial_model.as_ref()
        && holds(initial)
    {
        lost.note(
            &Model::from_initial_snapshot(initial)?,
            (candidate, &now),
            until,
        )?;
    }
    lost.with_records(engine, candidate)
}

fn added_types<'a>(previous: &Model, candidate: &'a Model) -> BTreeSet<&'a str> {
    candidate
        .object_types()
        .map(|object| object.name.as_str())
        .filter(|name| !previous.has_type(name))
        .collect()
}

pub(super) fn check_returning_types<E: SqlEngine>(
    engine: &E,
    previous: &Model,
    candidate: &Model,
) -> Result<(), CellError> {
    let added = added_types(previous, candidate);
    let lost = lost_markings(engine, candidate, &added, Some(previous.ddl_hash()))?;
    let (mut unmarked, mut missing) = (Vec::new(), Vec::new());
    for found in lost.stated.keys() {
        let name = found.object_type.as_str();
        match &found.property {
            Some(property) if !candidate.definition_markings(name)?.contains_key(property) => {
                missing.push(format!("`{name}.{property}` with `{}`", found.marking));
            }
            Some(property) => unmarked.push(format!("`{}` on `{name}.{property}`", found.marking)),
            None => unmarked.push(format!("`{}` on `{name}`", found.marking)),
        }
    }
    let mut reasons = Vec::new();
    if !unmarked.is_empty() {
        reasons.push(format!(
            "without markings they had: {}. State these markings again",
            unmarked.join(", ")
        ));
    }
    if !missing.is_empty() {
        reasons.push(format!(
            "without marked fields they had: {}. Bring these fields back with their markings",
            missing.join(", ")
        ));
    }
    if reasons.is_empty() {
        return Ok(());
    }
    Err(CellError::DefinitionMigrationRefused(format!(
        "install brings back object types with saved versions {}",
        reasons.join(", and ")
    )))
}

pub(crate) fn markings_to_state_again<E: SqlEngine>(
    engine: &E,
) -> Result<BTreeSet<DroppedMarking>, CellError> {
    let Some((_, model)) = active_model(engine)? else {
        return Ok(BTreeSet::new());
    };
    let names = model
        .object_types()
        .map(|object| object.name.as_str())
        .collect();
    let lost = lost_markings(engine, &model, &names, None)?;
    Ok(lost.stated.into_keys().collect())
}

fn newly_marked_whole<'a>(
    previous: &Model,
    candidate: &'a Model,
) -> Result<Vec<&'a str>, CellError> {
    let mut found = Vec::new();
    for object in candidate.object_types() {
        let name = object.name.as_str();
        let held = if previous.has_type(name) {
            previous.object_markings(name)?
        } else {
            BTreeSet::new()
        };
        if !candidate.object_markings(name)?.is_subset(&held) {
            found.push(name);
        }
    }
    Ok(found)
}

fn saved_links<E: SqlEngine>(
    engine: &E,
    model: &Model,
    object_type: &str,
    most: u64,
) -> Result<u64, CellError> {
    if !model.has_type(object_type) {
        return Ok(0);
    }
    let (chain, aliases) = (
        model.chain(object_type)?,
        model.interface_aliases(object_type),
    );
    let tables = model.tables(object_type)?;
    let (Some(root), Some(own)) = (tables.first(), tables.last()) else {
        return Err(CellError::UnknownObjectType(object_type.to_owned()));
    };
    let (root, own) = (quote_identifier(&root.table), quote_identifier(&own.table));
    let ends = |declared: &str| crate::review_subjects::model_is_a(chain, &aliases, declared);
    let type_of = |row: &str, id: &str| {
        format!(
            r#"(SELECT r."{TYPE_COLUMN}" FROM {root} AS r
                WHERE r."{WORLD_COLUMN}" = {row}."{WORLD_COLUMN}" AND r."{ID_COLUMN}" = {row}."{id}")"#
        )
    };
    let mut unrelated = Vec::new();
    for other in model.object_types() {
        let name = other.name.as_str();
        if model.chain(name)?.first() != chain.first() {
            unrelated.push(name);
        }
    }
    let unrelated = crate::codec::canonical_json(&unrelated)?;
    let to_another = format!(
        r#"AND NOT EXISTS (SELECT 1 FROM "{LINK_VERSIONS}" AS v
            WHERE v."world" = p."{WORLD_COLUMN}" AND v."link_table" = ?3
            AND v."source" = p."{SOURCE_COLUMN}" AND v."target" = p."{TARGET_COLUMN}"
            AND v."target_type" IN (SELECT value FROM json_each(?4)))"#
    );
    let mut found = 0_u64;
    for link in &model.schema().link_tables {
        let from = ends(link.source.as_str());
        let to = ends(link.target.as_str());
        let table = quote_identifier(&link.table);
        let by_target = quote_identifier(&format!("{}/target", link.table));
        let not_yet_counted = if from {
            format!("AND ?1 IS NOT {}", type_of("p", SOURCE_COLUMN))
        } else {
            String::new()
        };
        let shared = !model.has_type(link.target.as_str());
        let starting = (SOURCE_COLUMN, String::new(), String::new(), false);
        let ending = (
            TARGET_COLUMN,
            format!("INDEXED BY {by_target}"),
            not_yet_counted,
            shared,
        );
        for (column, index, not_yet_counted, shared) in from
            .then_some(starting)
            .into_iter()
            .chain(to.then_some(ending))
        {
            let left = most.saturating_sub(found);
            if left == 0 {
                return Ok(found);
            }
            let mut values = params![object_type, to_i64(left, "link count")?].to_vec();
            let to_another = if shared {
                values.push(SqlValue::from(&link.table));
                values.push(SqlValue::from(&unrelated));
                to_another.as_str()
            } else {
                ""
            };
            let rows: i64 = engine.query_row(
                &format!(
                    r#"SELECT COUNT(*) FROM (SELECT 1 FROM {own} AS o CROSS JOIN {table} AS p {index}
                        ON p."{WORLD_COLUMN}" = o."{WORLD_COLUMN}" AND p."{column}" = o."{ID_COLUMN}"
                        WHERE ?1 = {} {not_yet_counted} {to_another} LIMIT ?2)"#,
                    type_of("o", ID_COLUMN)
                ),
                &values,
                |row| row.get(0),
            )?;
            found = found.saturating_add(to_u64(rows, "link count")?);
        }
    }
    Ok(found)
}

fn newly_marked_links<E: SqlEngine>(
    engine: &E,
    previous: &Model,
    candidate: &Model,
    most: u64,
) -> Result<BTreeMap<String, u64>, CellError> {
    let mut found = BTreeMap::new();
    for name in newly_marked_whole(previous, candidate)? {
        let links = saved_links(engine, previous, name, most)?;
        if links > 0 {
            found.insert(name.to_owned(), links);
        }
    }
    Ok(found)
}

pub(crate) fn links_marked_by_this_release<E: SqlEngine>(
    engine: &E,
) -> Result<BTreeMap<String, u64>, CellError> {
    let Some((_, model)) = active_model(engine)? else {
        return Ok(BTreeMap::new());
    };
    newly_marked_links(engine, model.as_saved()?, &model, MOST_LINKS_COUNTED)
}

pub(crate) fn active_model<E: SqlEngine>(
    engine: &E,
) -> Result<Option<(InstalledDefinitionSet, Model)>, CellError> {
    let Some(active) = HostStore::read_active_definitions(engine)? else {
        return Ok(None);
    };
    let install = crate::export_journal::read_record(engine, active.commit_seq)?
        .and_then(|record| record.definition_install)
        .ok_or_else(|| CellError::Engine("missing active definition model".to_owned()))?;
    let model = Model::from_retained_install(&install)?;
    Ok(Some((active, model)))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DroppedMarking {
    pub object_type: String,
    pub property: Option<String>,
    pub marking: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MarkingChanges {
    pub marked_after_saving: BTreeSet<String>,
    pub marked_after_linking: BTreeSet<String>,
    pub dropped: BTreeSet<DroppedMarking>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CopiedMarkings {
    pub copies: BTreeSet<CopiedMarking>,
    pub unread: BTreeSet<String>,
    pub unread_versions: BTreeSet<u64>,
    pub unread_origin: bool,
}

type Marked = BTreeMap<MarkedPlace, BTreeSet<MarkingId>>;

fn marked_places(model: &Model, object_type: &str) -> Result<Marked, CellError> {
    let stated = model.definition_markings(object_type)?.into_iter();
    Ok(stated
        .map(|(place, markings)| marked_place(object_type, &place, markings))
        .collect())
}

fn applied_places(model: &Model, object_type: &str) -> Result<Marked, CellError> {
    let stated = model.definition_markings(object_type)?.into_iter();
    let mut applied = stated
        .map(|(place, markings)| (place, markings.into_iter().collect()))
        .collect::<BTreeMap<String, BTreeSet<String>>>();
    model.close_computed_markings(object_type, &mut applied)?;
    Ok(applied
        .into_iter()
        .map(|(place, markings)| marked_place(object_type, &place, markings))
        .collect())
}

fn marked_place(
    object_type: &str,
    place: &str,
    markings: impl IntoIterator<Item = String>,
) -> (MarkedPlace, BTreeSet<MarkingId>) {
    let place = if place == MARKING_OCCURRENCE {
        MarkedPlace::whole(object_type)
    } else {
        MarkedPlace::field(object_type, place)
    };
    (place, markings.into_iter().map(MarkingId).collect())
}

fn newly_marked_places(
    previous: &Model,
    candidate: &Model,
    object_type: &str,
) -> Result<Marked, CellError> {
    let mut added = marked_places(candidate, object_type)?;
    if previous.has_type(object_type) {
        for (place, held) in marked_places(previous, object_type)? {
            if let Some(markings) = added.get_mut(&place) {
                markings.retain(|marking| !held.contains(marking));
            }
        }
    }
    let whole = MarkedPlace::whole(object_type);
    let on_the_type = added.get(&whole).cloned().unwrap_or_default();
    for (place, markings) in &mut added {
        if *place != whole {
            markings.retain(|marking| !on_the_type.contains(marking));
        }
    }
    added.retain(|_, markings| !markings.is_empty());
    Ok(added)
}

fn dropped_markings(
    previous: &Model,
    candidate: &Model,
) -> Result<BTreeSet<DroppedMarking>, CellError> {
    let mut dropped = BTreeSet::new();
    for object in previous.object_types() {
        let name = object.name.as_str();
        if !candidate.has_type(name) {
            continue;
        }
        let new = candidate.definition_markings(name)?;
        for (place, markings) in previous.definition_markings(name)? {
            let kept = new.get(&place).map_or_default(Vec::as_slice);
            for marking in markings
                .into_iter()
                .filter(|marking| !kept.contains(marking))
            {
                dropped.insert(DroppedMarking {
                    object_type: name.to_owned(),
                    property: (place != MARKING_OCCURRENCE).then(|| place.clone()),
                    marking,
                });
            }
        }
    }
    Ok(dropped)
}

impl<E: SqlEngine> HostStore<E> {
    pub fn copied_markings(
        &self,
        candidate: &Model,
        marked: &BTreeSet<String>,
    ) -> Result<CopiedMarkings, CellError> {
        let mut added = Marked::new();
        for object_type in marked {
            added.extend(newly_marked_places(&self.model, candidate, object_type)?);
        }
        if added.is_empty() {
            return Ok(CopiedMarkings::default());
        }
        let mut now = Marked::new();
        for object in candidate.object_types() {
            now.extend(applied_places(candidate, object.name.as_str())?);
        }
        let mut flows = ValueFlows::default();
        let versions = self.read().installed_definition_versions()?;
        let mut told = CopiedMarkings {
            unread_origin: versions.first().is_none_or(|first| first.commit_seq > 1),
            ..CopiedMarkings::default()
        };
        let mut read = BTreeSet::new();
        for installed in &versions {
            if !read.insert(installed.canonical_set.as_str()) {
                continue;
            }
            match serde_json::from_str::<Vec<ArtifactEnvelope>>(&installed.canonical_set) {
                Ok(artifacts) => flows.add(&artifacts),
                Err(_unread) => {
                    told.unread_versions.insert(installed.version);
                }
            }
        }
        told.copies = flows.reached(&added, &now);
        told.unread.clone_from(flows.unread());
        Ok(told)
    }

    pub fn marking_changes(&self, candidate: &Model) -> Result<MarkingChanges, CellError> {
        self.read().check_live()?;
        let mut dropped = dropped_markings(&self.model, candidate)?;
        let added = added_types(&self.model, candidate);
        let lost = lost_markings(&self.conn, candidate, &added, Some(self.model.ddl_hash()))?;
        dropped.extend(lost.loose.into_keys());
        Ok(MarkingChanges {
            marked_after_saving: marked_after_saving(&self.conn, &self.model, candidate)?,
            marked_after_linking: newly_marked_links(&self.conn, &self.model, candidate, 1)?
                .into_keys()
                .collect(),
            dropped,
        })
    }
}
