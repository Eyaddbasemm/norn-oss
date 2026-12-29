use std::collections::{BTreeMap, BTreeSet};

use norn_checker::ifc::v2::lattice::LabelCatalog;
use norn_checker::ifc::v2::query_match::{
    ClassifiedFields, MarkingTable, RowField, filter_matches_runtime_terms, into_runtime_value,
    owned_runtime_query_value, runtime_filter_terms,
};
use norn_checker::ifc::v2::query_match_core::project_row;
use norn_ir::v2::claims::ClaimRef;
use norn_ir::v2::label::LabelSet;
use norn_ir::{MarkingId, ObjectTypeName, RuntimeObject};
use norn_kernel::FactKey;
use serde::{Deserialize, Serialize};

use crate::defs::Definitions;
use crate::snapshot::{Row, SnapshotHost};
use crate::values::wire_typed;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Query {
    pub object_type: ObjectTypeName,
    #[serde(default)]
    pub keys: Option<BTreeSet<String>>,
    #[serde(default, rename = "where")]
    pub filter: RuntimeObject,
    #[serde(default)]
    pub select: Option<BTreeSet<String>>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueryRow {
    pub object_type: ObjectTypeName,
    pub key: String,
    pub version: u64,
    pub values: RuntimeObject,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Answer {
    pub scope_key: String,
    pub version: u64,
    pub rows: Vec<QueryRow>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Overlay {
    #[serde(default)]
    pub rows: Vec<Patch>,
    #[serde(default)]
    pub consumed: Vec<ClaimRef>,
    #[serde(default)]
    pub now_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Patch {
    pub object_type: ObjectTypeName,
    pub key: String,
    pub values: RuntimeObject,
}

#[must_use]
pub(crate) fn answer(
    defs: &Definitions,
    host: &SnapshotHost,
    clearance: &[MarkingId],
    scope_key: &str,
    version: u64,
    query: &Query,
) -> Answer {
    let Ok(clearance_label) = defs.catalog.label(clearance) else {
        return Answer {
            scope_key: scope_key.to_owned(),
            version,
            rows: Vec::new(),
        };
    };
    let limit = query.limit.unwrap_or(usize::MAX);
    let filter_terms = runtime_filter_terms(&query.filter);
    let mut rows = Vec::new();
    let mut push = |row: &Row| {
        if rows.len() >= limit {
            return false;
        }
        if let Some((raw_fields, clearance)) = row_fields(defs, row, &clearance_label)
            && filter_matches_runtime_terms(&raw_fields, &filter_terms, &clearance)
        {
            let mut values: RuntimeObject = project_row(raw_fields, &clearance)
                .into_iter()
                .map(|p| (p.key, into_runtime_value(p.value)))
                .collect();
            if let Some(select) = &query.select {
                values.retain(|name, _| select.contains(name));
            }
            rows.push(QueryRow {
                object_type: row.object_type.clone(),
                key: row.key.clone(),
                version: row.version,
                values,
            });
        }
        rows.len() < limit
    };
    if let Some(keys) = &query.keys {
        for key in keys {
            let lookup = FactKey {
                object_type: query.object_type.clone(),
                key: key.clone(),
            };
            if let Some(row) = host.get(&lookup)
                && !push(row)
            {
                break;
            }
        }
    } else {
        host.for_each_of_type(&query.object_type, push);
    }
    Answer {
        scope_key: scope_key.to_owned(),
        version,
        rows,
    }
}

fn markings_flow<I>(catalog: &LabelCatalog, markings: I, clearance: &LabelSet) -> bool
where
    I: IntoIterator<Item = MarkingId>,
{
    let ids: Vec<MarkingId> = markings.into_iter().collect();
    catalog
        .label(&ids)
        .is_ok_and(|required| catalog.flows_to(&required, clearance))
}

fn row_fields(defs: &Definitions, row: &Row, clearance: &LabelSet) -> Option<ClassifiedFields> {
    if !row_is_cleared(defs, row, clearance) {
        return None;
    }
    let values = row.values.as_ref()?;
    let mut table = MarkingTable::new();
    let raw_fields = values
        .iter()
        .map(|(name, value)| {
            let runtime_markings = row
                .markings
                .get(name)
                .map(|marked| table.encode_strs(marked.iter().map(String::as_str)));
            let static_markings = Some(
                defs.properties
                    .get(&(row.object_type.clone(), name.clone()))
                    .map_or_else(Vec::new, |ids| {
                        table.encode_strs(ids.iter().map(MarkingId::as_str))
                    }),
            );
            let shown = defs
                .types
                .get(&(row.object_type.clone(), name.clone()))
                .map_or_else(|| value.clone(), |ty| wire_typed(ty, value));
            RowField {
                key: name.clone(),
                value: Some(owned_runtime_query_value(shown)),
                runtime_markings,
                static_markings,
            }
        })
        .collect();
    let clearance_table = table.clearance_table(|id| {
        defs.catalog
            .label([&MarkingId(id.to_owned())])
            .is_ok_and(|required| defs.catalog.flows_to(&required, clearance))
    });
    Some((raw_fields, clearance_table))
}

fn row_is_cleared(defs: &Definitions, row: &Row, clearance: &LabelSet) -> bool {
    row.markings.get("").is_some_and(|marked| {
        markings_flow(
            &defs.catalog,
            marked.iter().cloned().map(MarkingId),
            clearance,
        )
    })
}

pub(crate) fn apply_overlay(
    defs: &Definitions,
    clearance: &[MarkingId],
    host: &mut SnapshotHost,
    patches: Vec<Patch>,
) {
    let Ok(clearance_label) = defs.catalog.label(clearance) else {
        return;
    };
    for patch in patches {
        let fact_key = FactKey {
            object_type: patch.object_type.clone(),
            key: patch.key.clone(),
        };
        let patch_type = patch.object_type.clone();
        let patch_key = patch.key;
        let Some(row) = host.entry_mut_cow(
            fact_key,
            |existing| row_is_cleared(defs, existing, &clearance_label),
            || Row {
                object_type: patch_type.clone(),
                key: patch_key,
                version: 1,
                values: None,
                markings: BTreeMap::from([(String::new(), BTreeSet::new())]),
            },
        ) else {
            continue;
        };
        for (name, value) in patch.values {
            if name.is_empty() {
                continue;
            }
            let had_value = row.values.as_ref().is_some_and(|v| v.contains_key(&name));
            if let Some(existing_markings) = row.markings.get(&name) {
                if !markings_flow(
                    &defs.catalog,
                    existing_markings.iter().cloned().map(MarkingId),
                    &clearance_label,
                ) {
                    continue;
                }
            } else {
                let key = (patch.object_type.clone(), name.clone());
                if had_value || !defs.types.contains_key(&key) {
                    continue;
                }
                let declared = defs.properties.get(&key).map_or_else(BTreeSet::new, |ids| {
                    ids.iter().map(|marking| marking.0.clone()).collect()
                });
                if !markings_flow(
                    &defs.catalog,
                    declared.iter().cloned().map(MarkingId),
                    &clearance_label,
                ) {
                    continue;
                }
                row.markings.insert(name.clone(), declared);
            }
            row.values
                .get_or_insert_with(BTreeMap::new)
                .insert(name, value);
        }
    }
}
