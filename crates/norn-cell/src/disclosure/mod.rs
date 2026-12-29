use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use norn_checker::ifc::v2::query_match::{
    ClassifiedFields, MarkingTable, RowField, filter_matches_runtime_terms, into_runtime_value,
    owned_runtime_query_value, runtime_filter_terms,
};
use norn_checker::ifc::v2::query_match_core::project_row;
use norn_ir::{ArtifactEnvelope, MarkingId, MarkingIr, RuntimeValue};
use serde::Serialize;

use crate::classification::ClassificationLabel;
use crate::engine::{DefaultEngine, SqlEngine};
use crate::kept_count::KeptGroups;
use crate::read::ClassifiedRecord;
use crate::{CellError, HostReader, HostStore, MAIN_WORLD, MarkingDeclassification, ObjectRecord};

const SCAN_PAGE: usize = 128;
type MarkingCatalog = BTreeMap<MarkingId, MarkingIr>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadMarkings {
    fields: BTreeMap<String, Vec<String>>,
    deciding: BTreeSet<String>,
}

impl ReadMarkings {
    #[must_use]
    pub const fn by_field(&self) -> &BTreeMap<String, Vec<String>> {
        &self.fields
    }

    #[must_use]
    pub const fn deciding(&self) -> &BTreeSet<String> {
        &self.deciding
    }
}

macro_rules! disclosure_types { ($($item:item)*) => {$($item)*}; }

disclosure_types! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum DisclosureRole { Read, Declassify }
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    pub struct DeclassificationGrant {
        pub object_type: String, pub key: String, pub property: String,
        pub version: u64, pub markings: BTreeSet<String>,
    }
    pub struct AuthorityGrants {
        pub principal: String, pub clearance: ClassificationLabel,
        pub roles: BTreeMap<DisclosureRole, BTreeSet<String>>,
        pub declassifications: BTreeSet<DeclassificationGrant>,
    }
    pub struct CallerAuthority { cell: Arc<()>, grants: AuthorityGrants }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Serialize)]
    pub enum DisclosureError {
        #[error("disclosure.unavailable")] #[serde(rename = "disclosure.unavailable")] Unavailable,
    }
    #[derive(Debug, Clone, PartialEq, Serialize)] #[serde(transparent)]
    pub struct DisclosedField(RuntimeValue);
    #[derive(Debug, Clone, PartialEq, Serialize)] #[serde(transparent)]
    pub struct DisclosedObject(DisclosedRow);
    #[derive(Debug, Clone, PartialEq, Serialize)] #[serde(rename_all = "camelCase")]
    pub struct DisclosedRow { object_type: String, id: String, fields: BTreeMap<String, DisclosedField> }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct KeptTotal { pub listed: u64, pub held: u64 }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TotalState { Counted(KeptTotal), Counting, NotKept }
    #[derive(Debug, Clone)]
    pub(crate) struct CachedCatalog { identity: Option<(u64, String)>, external_version: u64, catalog: Arc<MarkingCatalog> }
    pub struct GovernedReadView<'a, E: SqlEngine = DefaultEngine> { store: &'a HostStore<E>, authority: &'a CallerAuthority }
    pub struct CellStore<'a, E: SqlEngine = DefaultEngine>(&'a HostStore<E>);
    struct Projection<'a, E: SqlEngine> { reader: HostReader<'a, E>, catalog: Arc<MarkingCatalog>, authority: &'a CallerAuthority, role: DisclosureRole, reveals: Option<&'a [String]> }
}

impl From<&MarkingDeclassification> for DeclassificationGrant {
    fn from(c: &MarkingDeclassification) -> Self {
        Self {
            object_type: c.object_type.clone(),
            key: c.key.clone(),
            property: c.property.clone(),
            version: c.expected_version,
            markings: c.markings.iter().cloned().collect(),
        }
    }
}

impl<E: SqlEngine> HostStore<E> {
    #[must_use]
    pub fn issue_caller_authority(&self, grants: AuthorityGrants) -> CallerAuthority {
        CallerAuthority {
            cell: Arc::clone(&self.instance_identity),
            grants,
        }
    }
    pub fn kept_total(
        &self,
        authority: &CallerAuthority,
        reveals: &[String],
        object_type: &str,
        mut reads: impl FnMut(&str, &str) -> (bool, bool),
    ) -> Result<TotalState, CellError> {
        authority
            .check(self, DisclosureRole::Read)
            .map_err(|DisclosureError::Unavailable| {
                CellError::ComputeRefused("disclosure.unavailable")
            })?;
        self.conn.read_snapshot(|| {
            let groups = match self.kept_groups(object_type)? {
                KeptGroups::Ready(groups) => groups,
                KeptGroups::Counting => return Ok(TotalState::Counting),
                KeptGroups::NotKept => return Ok(TotalState::NotKept),
            };
            let reader = self.read();
            let held = reader.quarantined_object_types(object_type)?;
            let catalog = catalog(self, &reader)?;
            let projection = Projection {
                reader,
                catalog,
                authority,
                reveals: Some(reveals),
                role: DisclosureRole::Read,
            };
            let mut decided = Vec::with_capacity(groups.len());
            for (group, records) in groups {
                let (counted, values) = reads(&group.object_type, &group.scope);
                let known = projection.permits_group(&group)?;
                let held = held.contains(&group.object_type);
                decided.push((records, known && counted && !held, known && values && held));
            }
            let total = |permitted: fn(&(u64, bool, bool)) -> bool| {
                crate::kept_count::permitted_records(
                    decided.iter().map(|group| (group.0, permitted(group))),
                )
            };
            Ok(total(|group| group.1)
                .zip(total(|group| group.2))
                .map_or(TotalState::NotKept, |(listed, held)| {
                    TotalState::Counted(KeptTotal { listed, held })
                }))
        })
    }
    pub fn classified_for_read<'r>(
        &self,
        authority: &CallerAuthority,
        reveals: &[String],
        records: &[&'r ObjectRecord],
    ) -> Result<Vec<ClassifiedRecord<'r, ReadMarkings>>, CellError> {
        authority
            .check(self, DisclosureRole::Read)
            .map_err(|DisclosureError::Unavailable| {
                CellError::ComputeRefused("disclosure.unavailable")
            })?;
        self.conn.read_snapshot(|| {
            let reader = self.read();
            let catalog = catalog(self, &reader)?;
            let projection = Projection {
                reader,
                catalog,
                authority,
                reveals: Some(reveals),
                role: DisclosureRole::Read,
            };
            let checks = projection.reader.classified_records(MAIN_WORLD, records)?;
            checks
                .into_iter()
                .map(|check| {
                    let deciding = projection.permitted_markings(&check)?;
                    let markings = check
                        .markings
                        .zip(deciding)
                        .map(|(fields, deciding)| ReadMarkings { fields, deciding });
                    Ok(ClassifiedRecord {
                        record: check.record,
                        held: check.held && markings.is_some(),
                        occurrence: BTreeSet::new(),
                        markings,
                    })
                })
                .collect::<Result<Vec<_>, CellError>>()
        })
    }

    #[must_use]
    pub const fn caller_store(&self) -> CellStore<'_, E> {
        CellStore(self)
    }
}

impl CallerAuthority {
    fn check<E: SqlEngine>(
        &self,
        store: &HostStore<E>,
        role: DisclosureRole,
    ) -> Result<(), DisclosureError> {
        if Arc::ptr_eq(&self.cell, &store.instance_identity)
            && !self.grants.principal.trim().is_empty()
            && self
                .grants
                .roles
                .get(&role)
                .is_some_and(|s| s.iter().any(|x| !x.trim().is_empty()))
        {
            Ok(())
        } else {
            Err(DisclosureError::Unavailable)
        }
    }
    fn permits_scope(&self, role: DisclosureRole, scope: &str) -> bool {
        !scope.trim().is_empty()
            && self
                .grants
                .roles
                .get(&role)
                .is_some_and(|s| s.contains(scope))
    }
    fn permits_label(&self, role: DisclosureRole, label: &ClassificationLabel) -> bool {
        (!label.local_only() || role == DisclosureRole::Read)
            && label.flows_to(&self.grants.clearance)
    }
}

impl From<CellError> for DisclosureError {
    fn from(_: CellError) -> Self {
        Self::Unavailable
    }
}
impl DisclosedField {
    #[must_use]
    pub const fn value(&self) -> &RuntimeValue {
        &self.0
    }
}
impl DisclosedObject {
    #[must_use]
    pub const fn row(&self) -> &DisclosedRow {
        &self.0
    }
}
impl DisclosedRow {
    #[must_use]
    pub fn object_type(&self) -> &str {
        &self.object_type
    }
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
    #[must_use]
    pub const fn fields(&self) -> &BTreeMap<String, DisclosedField> {
        &self.fields
    }
}
fn catalog<E: SqlEngine>(
    store: &HostStore<E>,
    reader: &HostReader<'_, E>,
) -> Result<Arc<MarkingCatalog>, CellError> {
    let (external, identity) = (
        store.conn.external_data_version()?,
        reader.active_definitions_identity()?,
    );
    if let Some(ev) = external
        && let Some(cached) = store.disclosure_catalog.borrow().as_ref()
        && cached.external_version == ev
        && cached.identity == identity
    {
        return Ok(Arc::clone(&cached.catalog));
    }
    *store.disclosure_catalog.borrow_mut() = None;
    let cat = match identity.as_ref() {
        None => Arc::new(BTreeMap::new()),
        Some((ver, receipt)) => {
            let inst = reader.installed_definitions(Some(*ver))?.ok_or_else(|| {
                CellError::LedgerCorrupt {
                    seq: *ver,
                    reason: "active definitions pointer has no retained version".to_owned(),
                }
            })?;
            if inst.version != *ver || inst.receipt_sha256 != *receipt {
                return Err(CellError::LedgerCorrupt {
                    seq: *ver,
                    reason: "active definitions changed while reading disclosure catalog"
                        .to_owned(),
                });
            }
            let artifacts: Vec<ArtifactEnvelope> =
                serde_json::from_str(&inst.canonical_set).map_err(CellError::Json)?;
            Arc::new(norn_checker::marking_catalog_from_artifacts(&artifacts))
        }
    };
    if let Some(ev) = external {
        *store.disclosure_catalog.borrow_mut() = Some(CachedCatalog {
            identity,
            external_version: ev,
            catalog: Arc::clone(&cat),
        });
    }
    Ok(cat)
}

impl<'store, E: SqlEngine> CellStore<'store, E> {
    #[must_use]
    pub const fn read<'a>(&self, authority: &'a CallerAuthority) -> GovernedReadView<'a, E>
    where
        'store: 'a,
    {
        GovernedReadView {
            store: self.0,
            authority,
        }
    }
}

impl<E: SqlEngine> GovernedReadView<'_, E> {
    pub fn object(
        &self,
        object_type: &str,
        id: &str,
    ) -> Result<Option<DisclosedObject>, DisclosureError> {
        self.authority.check(self.store, DisclosureRole::Read)?;
        Ok(self.store.conn.read_snapshot(|| {
            let reader = self.store.read();
            let Some(row) = reader.object(MAIN_WORLD, object_type, id)? else {
                return Ok(None);
            };
            let cat = catalog(self.store, &reader)?;
            let projection = Projection {
                reader,
                catalog: cat,
                authority: self.authority,
                role: DisclosureRole::Read,
                reveals: None,
            };
            let checks = projection.reader.classified_records(MAIN_WORLD, &[&row])?;
            let [check] = checks.as_slice() else {
                return Ok(None);
            };
            Ok(projection.project_classified(check)?.map(DisclosedObject))
        })?)
    }

    pub fn may_count(
        &self,
        object_type: &str,
        id: &str,
        version: u64,
    ) -> Result<bool, DisclosureError> {
        self.authority.check(self.store, DisclosureRole::Read)?;
        Ok(self.store.conn.read_snapshot(|| {
            let reader = self.store.read();
            let Some(row) = reader.object(MAIN_WORLD, object_type, id)? else {
                return Ok(false);
            };
            if row.version != version {
                return Ok(false);
            }
            let cat = catalog(self.store, &reader)?;
            let projection = Projection {
                reader,
                catalog: cat,
                authority: self.authority,
                role: DisclosureRole::Read,
                reveals: None,
            };
            let checks = projection.reader.classified_records(MAIN_WORLD, &[&row])?;
            let [check] = checks.as_slice() else {
                return Ok(false);
            };
            Ok(!check.held && projection.permits_identity(check)?)
        })?)
    }

    pub fn list(
        &self,
        object_type: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DisclosedRow>, DisclosureError> {
        self.select(
            DisclosureRole::Read,
            object_type,
            &BTreeMap::new(),
            after,
            limit,
        )
    }

    pub fn query(
        &self,
        object_type: &str,
        filter: &BTreeMap<String, RuntimeValue>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DisclosedRow>, DisclosureError> {
        self.select(DisclosureRole::Read, object_type, filter, after, limit)
    }

    fn select(
        &self,
        role: DisclosureRole,
        object_type: &str,
        filter: &BTreeMap<String, RuntimeValue>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DisclosedRow>, DisclosureError> {
        self.authority.check(self.store, role)?;
        Ok(self.store.conn.read_snapshot(|| {
            let reader = self.store.read();
            let cat = catalog(self.store, &reader)?;
            Projection {
                reader,
                catalog: cat,
                authority: self.authority,
                role,
                reveals: None,
            }
            .project_page(object_type, filter, after, limit)
        })?)
    }
}

impl<E: SqlEngine> Projection<'_, E> {
    fn project_page(
        &self,
        object_type: &str,
        filter: &BTreeMap<String, RuntimeValue>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DisclosedRow>, CellError> {
        if !self.reader.model().has_type(object_type) {
            return Err(CellError::UnknownObjectType(object_type.to_owned()));
        }
        let filter_terms = runtime_filter_terms(filter);
        let (mut rows, mut cursor) = (Vec::new(), after.map(str::to_owned));
        while rows.len() < limit {
            let page =
                self.reader
                    .list_after(MAIN_WORLD, object_type, cursor.as_deref(), SCAN_PAGE)?;
            let Some(last) = page.last() else { break };
            cursor = Some(last.id.clone());
            let done = page.len() < SCAN_PAGE;
            let classified = self
                .reader
                .classified_records(MAIN_WORLD, &page.iter().collect::<Vec<_>>())?;
            for check in &classified {
                let Some((raw_fields, clearance)) = self.classified_fields(check)? else {
                    continue;
                };
                if !filter_matches_runtime_terms(&raw_fields, &filter_terms, &clearance) {
                    continue;
                }
                rows.push(project_disclosed_row(check.record, raw_fields, &clearance));
                if rows.len() == limit {
                    return Ok(rows);
                }
            }
            if done {
                break;
            }
        }
        Ok(rows)
    }

    fn permits<'b>(&self, ids: impl IntoIterator<Item = &'b str>) -> bool {
        ids.into_iter().all(|id| {
            id != "norn.unknown-lineage"
                && self
                    .reveals
                    .is_none_or(|grants| crate::review_subjects::contains_exact(grants, id))
                && self
                    .catalog
                    .get(&MarkingId(id.to_owned()))
                    .is_some_and(|marking| {
                        marking.id.as_str() == id
                            && self.authority.permits_label(
                                self.role,
                                &ClassificationLabel::from_marking(marking),
                            )
                    })
        })
    }

    fn permits_group(&self, group: &crate::kept_count::RecordGroup) -> Result<bool, CellError> {
        let record = ObjectRecord {
            object_type: group.object_type.clone(),
            id: String::new(),
            scope: group.scope.clone(),
            version: 0,
            values: BTreeMap::new(),
        };
        let markings = self
            .reader
            .identity_properties(&group.object_type)?
            .into_iter()
            .map(|property| (property, Vec::new()))
            .collect();
        self.permits_identity(&ClassifiedRecord {
            record: &record,
            held: false,
            markings: Some(markings),
            occurrence: group.markings.clone(),
        })
    }

    fn deciding_markings(
        &self,
        check: &ClassifiedRecord<'_>,
    ) -> Result<Option<BTreeSet<String>>, CellError> {
        let rec = check.record;
        let Some(markings) = check.markings.as_ref() else {
            return Ok(None);
        };
        let mut deciding = check.occurrence.clone();
        if rec.object_type == norn_kernel::ACTION_CALL_TYPE {
            deciding.extend(markings.values().flatten().cloned());
        }
        for property in self.reader.identity_properties(&rec.object_type)? {
            let Some(ids) = markings.get(&property) else {
                return Ok(None);
            };
            deciding.extend(ids.iter().cloned());
        }
        Ok(Some(deciding))
    }

    fn permitted_markings(
        &self,
        check: &ClassifiedRecord<'_>,
    ) -> Result<Option<BTreeSet<String>>, CellError> {
        if !self.authority.permits_scope(self.role, &check.record.scope) {
            return Ok(None);
        }
        Ok(self
            .deciding_markings(check)?
            .filter(|deciding| self.permits(deciding.iter().map(String::as_str))))
    }

    fn permits_identity(&self, check: &ClassifiedRecord<'_>) -> Result<bool, CellError> {
        Ok(self.permitted_markings(check)?.is_some())
    }

    fn classified_fields(
        &self,
        check: &ClassifiedRecord<'_>,
    ) -> Result<Option<ClassifiedFields>, CellError> {
        if check.held || !self.permits_identity(check)? {
            return Ok(None);
        }
        let rec = check.record;
        let Some(markings) = check.markings.as_ref() else {
            return Ok(None);
        };
        let mut table = MarkingTable::new();
        let raw_fields = rec
            .values
            .iter()
            .map(|(f, v)| RowField {
                key: f.clone(),
                value: Some(owned_runtime_query_value(v.clone())),
                runtime_markings: markings
                    .get(f)
                    .map(|ids| table.encode_strs(ids.iter().map(String::as_str))),
                static_markings: Some(Vec::new()),
            })
            .collect();
        let clearance = table.clearance_table(|id| self.permits(std::iter::once(id)));
        Ok(Some((raw_fields, clearance)))
    }

    fn project_classified(
        &self,
        check: &ClassifiedRecord<'_>,
    ) -> Result<Option<DisclosedRow>, CellError> {
        let Some((raw_fields, clearance)) = self.classified_fields(check)? else {
            return Ok(None);
        };
        Ok(Some(project_disclosed_row(
            check.record,
            raw_fields,
            &clearance,
        )))
    }
}

fn project_disclosed_row(
    record: &ObjectRecord,
    raw_fields: Vec<RowField<String, RuntimeValue>>,
    clearance: &[bool],
) -> DisclosedRow {
    let fields = project_row(raw_fields, clearance)
        .into_iter()
        .map(|p| (p.key, DisclosedField(into_runtime_value(p.value))))
        .collect();
    DisclosedRow {
        object_type: record.object_type.clone(),
        id: record.id.clone(),
        fields,
    }
}

#[cfg(all(test, feature = "native"))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use norn_checker::ifc::v2::query_match::{filter_matches_runtime_terms, runtime_filter_terms};
    use norn_ir::{MarkingId, MarkingIr, ObjectTypeDef, RuntimeValue};
    use serde_json::json;

    use super::{AuthorityGrants, DisclosureRole, Projection};
    use crate::classification::ClassificationLabel;
    use crate::read::ClassifiedRecord;
    use crate::{HostStore, Model, ObjectRecord};

    #[test]
    fn missing_marking_key_fails_closed_for_fields_and_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        let def: ObjectTypeDef = serde_json::from_value(json!({
            "name": "demo.Item",
            "identity": [{"name": "pk", "properties": ["code"]}],
            "properties": [
                {"id": "code", "type": {"kind": "text"}},
                {"id": "public", "type": {"kind": "text"}},
                {"id": "missing_key", "type": {"kind": "text"}}
            ]
        }))?;
        let model = Model::from_definitions(&[def], &[])?;
        let store = HostStore::open_in_memory(model)?;
        let authority = store.issue_caller_authority(AuthorityGrants {
            principal: "alice".to_owned(),
            clearance: ClassificationLabel::default(),
            roles: BTreeMap::from([(
                DisclosureRole::Read,
                BTreeSet::from(["org_demo/dev".to_owned()]),
            )]),
            declassifications: BTreeSet::new(),
        });
        let projection = Projection {
            reader: store.read(),
            catalog: Arc::new(BTreeMap::new()),
            authority: &authority,
            role: DisclosureRole::Read,
            reveals: None,
        };
        let record = ObjectRecord {
            object_type: "demo.Item".to_owned(),
            id: "item-1".to_owned(),
            scope: "org_demo/dev".to_owned(),
            version: 1,
            values: BTreeMap::from([
                ("code".to_owned(), RuntimeValue::String("C1".to_owned())),
                ("public".to_owned(), RuntimeValue::String("ok".to_owned())),
                (
                    "missing_key".to_owned(),
                    RuntimeValue::String("secret".to_owned()),
                ),
            ]),
        };

        let missing_identity = ClassifiedRecord {
            record: &record,
            held: false,
            occurrence: BTreeSet::new(),
            markings: Some(BTreeMap::from([("public".to_owned(), Vec::new())])),
        };
        assert!(!projection.permits_identity(&missing_identity)?);
        assert!(projection.project_classified(&missing_identity)?.is_none());

        let missing_field = ClassifiedRecord {
            record: &record,
            held: false,
            occurrence: BTreeSet::new(),
            markings: Some(BTreeMap::from([
                ("code".to_owned(), Vec::new()),
                ("public".to_owned(), Vec::new()),
            ])),
        };
        let disclosed = projection.project_classified(&missing_field)?;
        let row = disclosed.ok_or("expected row with verified identity")?;
        assert!(row.fields().contains_key("code"));
        assert!(row.fields().contains_key("public"));
        assert!(!row.fields().contains_key("missing_key"));
        Ok(())
    }

    fn null_filter_fixture() -> Result<(HostStore, MarkingIr), Box<dyn std::error::Error>> {
        let def: ObjectTypeDef = serde_json::from_value(json!({
            "name": "demo.Item",
            "identity": [{"name": "pk", "properties": ["code"]}],
            "properties": [
                {"id": "code", "type": {"kind": "text"}},
                {
                    "id": "explicit_null",
                    "type": {"kind": "text"},
                    "constraints": {"nullable": true}
                },
                {"id": "secret_val", "type": {"kind": "text"}, "constraints": {"nullable": true}},
                {"id": "secret_null", "type": {"kind": "text"}, "constraints": {"nullable": true}},
                {"id": "absent_field", "type": {"kind": "text"}, "constraints": {"nullable": true}}
            ]
        }))?;
        let secret_marking: MarkingIr = serde_json::from_value(json!({
            "id": "pii.secret",
            "label": "Secret",
            "severity": "high",
            "category": "pii",
            "mask": {"kind": "redacted"}
        }))?;
        let model = Model::from_definitions(&[def], &[])?;
        Ok((HostStore::open_in_memory(model)?, secret_marking))
    }

    fn item_record(
        secret_val: &str,
        include_secret_null: bool,
    ) -> (ObjectRecord, BTreeMap<String, Vec<String>>) {
        let mut values = BTreeMap::from([
            ("code".to_owned(), RuntimeValue::String("C1".to_owned())),
            ("explicit_null".to_owned(), RuntimeValue::Null),
            (
                "secret_val".to_owned(),
                RuntimeValue::String(secret_val.to_owned()),
            ),
        ]);
        let mut markings = BTreeMap::from([
            ("code".to_owned(), Vec::new()),
            ("explicit_null".to_owned(), Vec::new()),
            ("secret_val".to_owned(), vec!["pii.secret".to_owned()]),
        ]);
        if include_secret_null {
            values.insert("secret_null".to_owned(), RuntimeValue::Null);
            markings.insert("secret_null".to_owned(), vec!["pii.secret".to_owned()]);
        }
        (
            ObjectRecord {
                object_type: "demo.Item".to_owned(),
                id: "item-1".to_owned(),
                scope: "org_demo/dev".to_owned(),
                version: 1,
                values,
            },
            markings,
        )
    }

    #[test]
    fn where_null_rejects_absent_and_withheld_fields_and_matches_present_null()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, secret_marking) = null_filter_fixture()?;
        let roles = BTreeMap::from([(
            DisclosureRole::Read,
            BTreeSet::from(["org_demo/dev".to_owned()]),
        )]);
        let low = store.issue_caller_authority(AuthorityGrants {
            principal: "low".to_owned(),
            clearance: ClassificationLabel::default(),
            roles: roles.clone(),
            declassifications: BTreeSet::new(),
        });
        let high = store.issue_caller_authority(AuthorityGrants {
            principal: "high".to_owned(),
            clearance: ClassificationLabel::from_marking(&secret_marking),
            roles,
            declassifications: BTreeSet::new(),
        });
        let catalog = Arc::new(BTreeMap::from([(
            MarkingId("pii.secret".to_owned()),
            secret_marking,
        )]));
        let low_proj = Projection {
            reader: store.read(),
            catalog: Arc::clone(&catalog),
            authority: &low,
            role: DisclosureRole::Read,
            reveals: None,
        };
        let high_proj = Projection {
            reader: store.read(),
            catalog,
            authority: &high,
            role: DisclosureRole::Read,
            reveals: None,
        };
        let (record_a, markings_a) = item_record("alpha", true);
        let (record_b, markings_b) = item_record("beta", false);
        let check_a = ClassifiedRecord {
            record: &record_a,
            held: false,
            occurrence: BTreeSet::new(),
            markings: Some(markings_a),
        };
        let check_b = ClassifiedRecord {
            record: &record_b,
            held: false,
            occurrence: BTreeSet::new(),
            markings: Some(markings_b),
        };
        let (low_fields_a, low_clear_a) = low_proj
            .classified_fields(&check_a)?
            .ok_or("expected low fields a")?;
        let (low_fields_b, low_clear_b) = low_proj
            .classified_fields(&check_b)?
            .ok_or("expected low fields b")?;
        let low_row_a = low_proj
            .project_classified(&check_a)?
            .ok_or("expected low row a")?;
        let low_row_b = low_proj
            .project_classified(&check_b)?
            .ok_or("expected low row b")?;
        assert_eq!(low_row_a, low_row_b);
        for (field, value, expected) in [
            ("explicit_null", RuntimeValue::Null, true),
            ("absent_field", RuntimeValue::Null, false),
            ("secret_val", RuntimeValue::Null, false),
            ("secret_null", RuntimeValue::Null, false),
            (
                "secret_val",
                RuntimeValue::String("alpha".to_owned()),
                false,
            ),
        ] {
            let terms = runtime_filter_terms(&BTreeMap::from([(field.to_owned(), value)]));
            assert_eq!(
                filter_matches_runtime_terms(&low_fields_a, &terms, &low_clear_a),
                expected
            );
            assert_eq!(
                filter_matches_runtime_terms(&low_fields_b, &terms, &low_clear_b),
                expected
            );
        }
        let (high_fields_a, high_clear_a) = high_proj
            .classified_fields(&check_a)?
            .ok_or("expected high fields a")?;
        for (field, expected) in [
            ("secret_null", true),
            ("secret_val", false),
            ("absent_field", false),
        ] {
            let terms =
                runtime_filter_terms(&BTreeMap::from([(field.to_owned(), RuntimeValue::Null)]));
            assert_eq!(
                filter_matches_runtime_terms(&high_fields_a, &terms, &high_clear_a),
                expected
            );
        }
        Ok(())
    }
}
