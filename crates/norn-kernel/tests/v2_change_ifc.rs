use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;

use norn_ir::canonical::canonical_json_exact_of;
use norn_ir::quantity_ledger::QuantityRequest;
use norn_ir::{ActionRoot, ArtifactEnvelope, ObjectTypeDef, ObjectTypeName, RuntimeValue};
use norn_kernel::action_commit::v2_commit::V2Admitted;
use norn_kernel::action_commit::v2_exec::V2Policy;
use norn_kernel::action_commit::{commit_action, preflight_action};
use norn_kernel::cell_host::{
    BoundedFact, CellCommit, CellHost, CommitError, CommitReceipt, DueTimer, FactKey, FactMutation,
    FactState, FactVersion, FactWrite, JsonObject, LinkKey, LinkMarkingsLookup, LinkReadTarget,
    LinkState, Observed, OwnedRowsCommitProof, Performed, QuantityFenceMode,
};
use norn_kernel::{
    ActionAuthorizer, ActionAuthzRequest, ActionCall, ActionDenial, ActionOutcome,
    ActionReadAuthzRequest, ActionReadTypeAuthzRequest, ActionReferenceReads, ActionRefusal,
    Command, CreatorStampProof, DecisionTurn, FactEvent, LogicalTime, Refusable as _, SeenRecords,
    TypeCatalog, World,
};
use norn_testkit::cell_host::MemoryCell;
use norn_testkit::finite::check_oracle;
use serde_json::{Value, from_value, json};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const DOC: &str = "demo.Document";
const SEALED: &str = "demo.SealedDocument";
const TAG: &str = "demo.Tag";
const NOTE: &str = "demo.Note";
const SECRET: &str = "restricted.secret";
const UNKNOWN_LINEAGE: &str = "norn.unknown-lineage";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubRule {
    AppendOnly,
    FreezingOpen,
    FreezingClosed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MutationKind {
    LinkWrite,
    OwnedRowsRemove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MarkingMode {
    SupertypeDeclared,
    SubtypeDeclared,
    SubtypeFreezingFieldDeclared,
    RuntimeOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostMode {
    Polymorphic,
    StrictDeclaredType,
}

struct OracleHost {
    cell: MemoryCell<FactEvent, JsonObject, JsonObject>,
    markings: BTreeMap<FactKey, BTreeSet<String>>,
    mode: HostMode,
}

impl OracleHost {
    fn new(types: Vec<ObjectTypeDef>, mode: HostMode) -> Self {
        Self {
            cell: MemoryCell::new(|cmd: &Command<JsonObject>| cmd.payload.clone())
                .with_types(types),
            markings: BTreeMap::new(),
            mode,
        }
    }

    fn concrete_of(&self, key: &FactKey) -> Option<ObjectTypeName> {
        self.cell
            .load_bounded(key, u64::MAX)
            .ok()
            .flatten()
            .and_then(|fact| fact.concrete_type)
    }
}

impl CellHost for OracleHost {
    type Event = FactEvent;
    type Command = JsonObject;
    type Input = JsonObject;
    type Error = Infallible;

    fn load(&self, key: &FactKey) -> Result<FactState, Infallible> {
        self.cell.load(key)
    }

    fn load_bounded(
        &self,
        key: &FactKey,
        max_bytes: u64,
    ) -> Result<Option<BoundedFact>, Infallible> {
        self.cell.load_bounded(key, max_bytes)
    }

    fn load_projected(
        &self,
        key: &FactKey,
        _properties: &[&str],
        max_bytes: u64,
    ) -> Result<Option<BoundedFact>, Infallible> {
        self.cell.load_bounded(key, max_bytes)
    }

    fn load_link(&self, key: &LinkKey) -> Result<LinkState, Infallible> {
        self.cell.load_link(key)
    }

    fn read_link_targets(
        &self,
        source: &FactKey,
        link: &str,
        max_targets: usize,
        max_key_bytes: u64,
    ) -> Result<Option<Vec<LinkReadTarget>>, Infallible> {
        self.cell
            .read_link_targets(source, link, max_targets, max_key_bytes)
    }

    fn fact_property_markings(
        &self,
        key: &FactKey,
        _version: FactVersion,
        _properties: Option<&[&str]>,
    ) -> Result<Option<BTreeSet<String>>, Infallible> {
        let concrete = self.concrete_of(key);
        if self.mode == HostMode::StrictDeclaredType
            && concrete.as_ref().is_some_and(|ty| *ty != key.object_type)
        {
            return Ok(Some(BTreeSet::from([UNKNOWN_LINEAGE.to_owned()])));
        }
        let lookup = concrete.map_or_else(
            || key.clone(),
            |ty| FactKey::new(ty.as_str(), key.key.clone()),
        );
        Ok(Some(
            self.markings.get(&lookup).cloned().unwrap_or_default(),
        ))
    }

    fn link_markings(&self, _key: &LinkKey) -> Result<LinkMarkingsLookup, Infallible> {
        Ok(LinkMarkingsLookup::Known(BTreeSet::new()))
    }

    fn supports_v2_commit(&self) -> bool {
        true
    }

    fn commit(
        &mut self,
        commit: CellCommit<Self::Event, Self::Command, Self::Input>,
    ) -> Result<CommitReceipt, CommitError<Infallible>> {
        self.cell.commit(commit)
    }

    fn commit_v2(
        &mut self,
        commit: CellCommit<Self::Event, Self::Command, Self::Input>,
        _admitted: &V2Admitted,
        _stamp: Option<CreatorStampProof>,
        _references: Option<ActionReferenceReads>,
        _quantity: Option<(&QuantityRequest, &str, QuantityFenceMode)>,
    ) -> Result<CommitReceipt, CommitError<Infallible>> {
        self.cell.commit(commit)
    }

    fn commit_v2_owned_rows(
        &mut self,
        commit: CellCommit<Self::Event, Self::Command, Self::Input>,
        _admitted: &V2Admitted,
        _references: Option<ActionReferenceReads>,
        proof: OwnedRowsCommitProof,
    ) -> Result<CommitReceipt, CommitError<Infallible>> {
        self.cell.commit_owned_rows(commit, proof)
    }

    fn perform(&mut self) -> Result<Option<Performed<JsonObject>>, Infallible> {
        self.cell.perform()
    }

    fn observe(&mut self) -> Result<Option<Observed<JsonObject>>, Infallible> {
        self.cell.observe()
    }

    fn clock(&mut self) -> Result<Option<DueTimer<JsonObject>>, Infallible> {
        self.cell.clock()
    }

    fn publish(&mut self, receipt: &CommitReceipt) -> Result<(), Infallible> {
        self.cell.publish(receipt)
    }
}

struct TestAuth<'a> {
    policy: &'a V2Policy,
    cleared: bool,
    hide_doc: bool,
}

impl ActionAuthorizer for TestAuth<'_> {
    fn v2_policy(&self) -> Option<&V2Policy> {
        Some(self.policy)
    }

    fn reveals_marking(&self, _: &str, _: &str) -> bool {
        self.cleared
    }

    fn opens_outcome(&self) -> bool {
        self.cleared
    }

    fn authorize(&self, request: &ActionAuthzRequest<'_>) -> Result<(), ActionDenial> {
        if self.hide_doc && request.target.object_type.as_str() == DOC {
            return Err(ActionDenial::Invisible);
        }
        Ok(())
    }

    fn authorize_read(&self, _: &ActionReadAuthzRequest<'_>) -> Result<(), ActionDenial> {
        Ok(())
    }

    fn authorize_read_type(&self, _: &ActionReadTypeAuthzRequest<'_>) -> Result<(), ActionDenial> {
        Ok(())
    }
}

fn entity_artifact(id: &str, payload: &Value) -> Result<ArtifactEnvelope, serde_json::Error> {
    from_value(json!({
        "irVersion": "0.1",
        "artifactId": id,
        "kind": "entity",
        "namespace": "demo",
        "name": id,
        "version": "1.0.0",
        "lifecycle": "draft",
        "scope": {"orgId": "org_demo", "environmentId": "dev"},
        "dependencies": [],
        "provenance": {"source": "system"},
        "payload": payload
    }))
}

fn sealed_object_def(rule: SubRule, marking_mode: MarkingMode) -> TestResult<Value> {
    let sealed_marks = if marking_mode == MarkingMode::SubtypeDeclared {
        json!([SECRET])
    } else {
        json!([])
    };
    let phase_marks = if marking_mode == MarkingMode::SubtypeFreezingFieldDeclared {
        json!([SECRET])
    } else {
        json!([])
    };
    let mut sealed_def = json!({
        "name": SEALED,
        "extends": DOC,
        "markings": sealed_marks,
        "properties": [{
            "id": "phase",
            "type": {"kind": "enum", "values": [{"value": "open"}, {"value": "closed"}]},
            "default": "open",
            "markings": phase_marks
        }]
    });
    let obj = sealed_def
        .as_object_mut()
        .ok_or("sealed object def is not an object")?;
    match rule {
        SubRule::AppendOnly => {
            obj.insert("immutable".to_owned(), json!(true));
        }
        SubRule::FreezingOpen | SubRule::FreezingClosed => {
            obj.insert(
                "lifecycles".to_owned(),
                json!([{
                    "property": "phase",
                    "initial": ["open"],
                    "terminal": [],
                    "immutable": ["closed"],
                    "transitions": [{"id": "seal", "from": ["open"], "to": "closed"}]
                }]),
            );
        }
    }
    Ok(sealed_def)
}

fn build_schema(
    rule: SubRule,
    marking_mode: MarkingMode,
    note_marked: bool,
) -> TestResult<(Vec<ObjectTypeDef>, V2Policy)> {
    let doc_marks = if marking_mode == MarkingMode::SupertypeDeclared {
        json!([SECRET])
    } else {
        json!([])
    };
    let note_marks = if note_marked {
        json!([SECRET])
    } else {
        json!([])
    };
    let doc_def = json!({
        "name": DOC,
        "markings": doc_marks,
        "properties": [{"id": "title", "type": {"kind": "text"}}],
        "links": [
            {"id": "tag", "target": TAG, "cardinality": {"from": "many", "to": "one"}},
            {"id": "notes", "target": NOTE, "cardinality": {"from": "one", "to": "many"}}
        ],
        "ownedCollections": [{
            "id": "notes",
            "childType": NOTE,
            "rowIdProperty": "row_id",
            "orderingKey": "position",
            "cascadeOnParentDelete": false,
            "maxRows": 3
        }]
    });
    let sealed_def = sealed_object_def(rule, marking_mode)?;
    let tag_def = json!({
        "name": TAG,
        "properties": [{"id": "name", "type": {"kind": "text"}}]
    });
    let note_def = json!({
        "name": NOTE,
        "markings": note_marks,
        "properties": [
            {"id": "label", "type": {"kind": "text"}},
            {"id": "row_id", "type": {"kind": "text"}},
            {"id": "position", "type": {"kind": "integer"}}
        ]
    });
    let defs: Vec<ObjectTypeDef> = vec![
        from_value(doc_def.clone())?,
        from_value(sealed_def.clone())?,
        from_value(tag_def.clone())?,
        from_value(note_def.clone())?,
    ];
    let artifacts = vec![
        entity_artifact(
            "demo.markings.entity",
            &json!({
                "entityVersion": "2.0",
                "markings": [{
                    "id": SECRET,
                    "label": "Secret",
                    "severity": "high",
                    "category": "restricted",
                    "mask": {"kind": "redacted"}
                }]
            }),
        )?,
        entity_artifact(
            "demo.Document.entity",
            &json!({"entityVersion": "2.0", "objectType": doc_def}),
        )?,
        entity_artifact(
            "demo.SealedDocument.entity",
            &json!({"entityVersion": "2.0", "objectType": sealed_def}),
        )?,
        entity_artifact(
            "demo.Tag.entity",
            &json!({"entityVersion": "2.0", "objectType": tag_def}),
        )?,
        entity_artifact(
            "demo.Note.entity",
            &json!({"entityVersion": "2.0", "objectType": note_def}),
        )?,
    ];
    let policy = V2Policy::from_artifacts(&artifacts)?;
    Ok((defs, policy))
}

fn build_action(kind: MutationKind, confidential: bool) -> TestResult<ActionRoot> {
    let mut ext_action = match kind {
        MutationKind::LinkWrite => json!({
            "contract": {
                "actionId": "demo.attach_tag",
                "actionVersion": "2",
                "bindings": [
                    {"name": "doc", "objectType": DOC, "mode": "pin"},
                    {"name": "tag", "objectType": TAG, "mode": "pin"}
                ]
            },
            "inputSchema": {},
            "slice": [{"key": "triggerObject", "name": "doc", "objectType": DOC}],
            "writes": [],
            "linkWrites": [{
                "alias": "doc",
                "link": "tag",
                "objectType": DOC,
                "targetType": TAG,
                "targetBinding": "tag"
            }],
            "preconditions": [],
            "refusals": [],
            "access": "demo.access",
            "scope": ["org", "environment"]
        }),
        MutationKind::OwnedRowsRemove => json!({
            "contract": {
                "actionId": "demo.replace_notes",
                "actionVersion": "2",
                "bindings": [{"name": "doc", "objectType": DOC, "mode": "pin"}]
            },
            "inputSchema": {
                "notes": {
                    "kind": "list",
                    "maxLen": 3,
                    "elem": {
                        "kind": "record",
                        "members": {"label": {"kind": "text", "maxBytes": 32}}
                    }
                }
            },
            "slice": [{"key": "triggerObject", "name": "doc", "objectType": DOC}],
            "writes": [],
            "ownedRows": [{
                "binding": "doc",
                "collection": "notes",
                "childType": NOTE,
                "input": "notes"
            }],
            "preconditions": [],
            "refusals": [],
            "access": "demo.access",
            "scope": ["org", "environment"]
        }),
    };
    if confidential {
        ext_action
            .as_object_mut()
            .ok_or("ext_action is not an object")?
            .insert("confidentialOutcome".to_owned(), json!([SECRET]));
    }
    let action_id = match kind {
        MutationKind::LinkWrite => "demo.attach_tag",
        MutationKind::OwnedRowsRemove => "demo.replace_notes",
    };
    Ok(from_value(json!({
        "actionId": action_id,
        "scopeRequired": ["orgId", "environmentId"],
        "idempotent": false,
        "ledgered": true,
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
        "outputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
        "access": {"artifactId": "demo.access.policy", "version": "1.0.0"},
        "extensions": {"norn.v2/1.0.0": {"action": ext_action}}
    }))?)
}

fn build_seed_action(concrete_type: &str) -> Result<ActionRoot, serde_json::Error> {
    let mut writes = vec![json!({
        "binding": "doc",
        "objectType": concrete_type,
        "property": "title",
        "rule": {
            "ruleId": "demo.seed_doc.write.title",
            "ruleVersion": "3",
            "params": {},
            "output": {"kind": "text", "maxBytes": 32},
            "slice": [],
            "program": {
                "params": [],
                "body": {
                    "lets": [{
                        "id": 0,
                        "ty": {"kind": "text", "maxBytes": 32},
                        "op": {"kind": "const", "value": {"kind": "text", "value": "sample"}}
                    }],
                    "result": 0
                }
            }
        }
    })];
    if concrete_type == SEALED {
        writes.push(json!({
            "binding": "doc",
            "objectType": concrete_type,
            "property": "phase",
            "rule": {
                "ruleId": "demo.seed_doc.write.phase",
                "ruleVersion": "3",
                "params": {},
                "output": {"kind": "enum", "values": ["open", "closed"]},
                "slice": [],
                "program": {
                    "params": [],
                    "body": {
                        "lets": [{
                            "id": 0,
                            "ty": {"kind": "enum", "values": ["open", "closed"]},
                            "op": {"kind": "const", "value": {"kind": "enum", "value": "open"}}
                        }],
                        "result": 0
                    }
                }
            }
        }));
    }
    from_value(json!({
        "actionId": "demo.seed_doc",
        "scopeRequired": ["orgId", "environmentId"],
        "idempotent": false,
        "ledgered": true,
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
        "outputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
        "access": {"artifactId": "demo.access.policy", "version": "1.0.0"},
        "extensions": {
            "norn.v2/1.0.0": {
                "action": {
                    "contract": {
                        "actionId": "demo.seed_doc",
                        "actionVersion": "2",
                        "bindings": [{"name": "doc", "objectType": concrete_type, "mode": "produce"}]
                    },
                    "inputSchema": {
                        "notes": {
                            "kind": "list",
                            "maxLen": 3,
                            "elem": {
                                "kind": "record",
                                "members": {"label": {"kind": "text", "maxBytes": 32}}
                            }
                        }
                    },
                    "slice": [],
                    "writes": writes,
                    "ownedRows": [{
                        "binding": "doc",
                        "collection": "notes",
                        "childType": NOTE,
                        "input": "notes"
                    }],
                    "preconditions": [],
                    "refusals": [],
                    "access": "demo.access",
                    "scope": ["org", "environment"]
                }
            }
        }
    }))
}

fn seed_host(
    defs: &[ObjectTypeDef],
    catalog: &TypeCatalog<'_>,
    policy: &V2Policy,
    (rule, kind, marking_mode, host_mode): (SubRule, MutationKind, MarkingMode, HostMode),
    concrete_type: Option<&str>,
) -> TestResult<OracleHost> {
    let mut host = OracleHost::new(defs.to_vec(), host_mode);
    match kind {
        MutationKind::LinkWrite => {
            let mut writes = vec![FactWrite {
                key: FactKey::new(TAG, "t1"),
                expected: FactVersion::ABSENT,
                mutation: FactMutation::Put {
                    values: from_value(json!({"name": "primary"}))?,
                },
            }];
            if let Some(concrete_type) = concrete_type {
                let mut values: JsonObject = from_value(json!({"title": "sample"}))?;
                if concrete_type == SEALED {
                    let phase = if rule == SubRule::FreezingClosed {
                        "closed"
                    } else {
                        "open"
                    };
                    values.insert("phase".to_owned(), RuntimeValue::String(phase.to_owned()));
                }
                writes.push(FactWrite {
                    key: FactKey::new(concrete_type, "d1"),
                    expected: FactVersion::ABSENT,
                    mutation: FactMutation::Put { values },
                });
            }
            host.commit(CellCommit {
                writes,
                ..CellCommit::empty()
            })?;
        }
        MutationKind::OwnedRowsRemove => {
            if let Some(concrete_type) = concrete_type {
                let seed_action = build_seed_action(concrete_type)?;
                let seed_auth = TestAuth {
                    policy,
                    cleared: true,
                    hide_doc: false,
                };
                let seed_call = ActionCall {
                    action: &seed_action,
                    action_artifact_id: "demo.seed_doc",
                    action_version: "1.0.0",
                    scope: BTreeMap::from([
                        ("orgId".to_owned(), "org_demo".to_owned()),
                        ("environmentId".to_owned(), "dev".to_owned()),
                    ]),
                    actor: "user:seeder".to_owned(),
                    approved_intent: None,
                    input: from_value(json!({
                        "ids": {"doc": "d1"},
                        "input": {"notes": [{"label": "kept"}]}
                    }))?,
                    idempotency_key: "k-seed".to_owned(),
                    object_type: None,
                    turn: DecisionTurn {
                        id: "turn-seed".to_owned(),
                        world: World::Main,
                        now: LogicalTime::from_millis(9_000),
                        consumes: None,
                    },
                    trace: None,
                    seen: SeenRecords::NotGiven,
                };
                commit_action(&mut host, catalog, &seed_call, &seed_auth)?;
                if concrete_type == SEALED && rule == SubRule::FreezingClosed {
                    let doc_key = FactKey::new(SEALED, "d1");
                    let state = host.load(&doc_key)?;
                    let mut values = state.values.unwrap_or_default();
                    values.insert(
                        "phase".to_owned(),
                        RuntimeValue::String("closed".to_owned()),
                    );
                    host.commit(CellCommit {
                        writes: vec![FactWrite {
                            key: doc_key,
                            expected: state.version,
                            mutation: FactMutation::Put { values },
                        }],
                        ..CellCommit::empty()
                    })?;
                }
            }
        }
    }
    if let Some(concrete_type) = concrete_type {
        let marked = match marking_mode {
            MarkingMode::SupertypeDeclared | MarkingMode::RuntimeOnly => true,
            MarkingMode::SubtypeDeclared | MarkingMode::SubtypeFreezingFieldDeclared => {
                concrete_type == SEALED
            }
        };
        if marked {
            host.markings.insert(
                FactKey::new(concrete_type, "d1"),
                BTreeSet::from([SECRET.to_owned()]),
            );
        }
    }
    Ok(host)
}

fn make_call<'a>(
    action: &'a ActionRoot,
    kind: MutationKind,
    actor: &str,
    key: &str,
) -> Result<ActionCall<'a>, serde_json::Error> {
    let input = match kind {
        MutationKind::LinkWrite => json!({"ids": {"doc": "d1", "tag": "t1"}, "input": {}}),
        MutationKind::OwnedRowsRemove => json!({"ids": {"doc": "d1"}, "input": {"notes": []}}),
    };
    Ok(ActionCall {
        action,
        action_artifact_id: "demo.action",
        action_version: "1.0.0",
        scope: BTreeMap::from([
            ("orgId".to_owned(), "org_demo".to_owned()),
            ("environmentId".to_owned(), "dev".to_owned()),
        ]),
        actor: actor.to_owned(),
        approved_intent: None,
        input: from_value(input)?,
        idempotency_key: key.to_owned(),
        object_type: None,
        turn: DecisionTurn {
            id: format!("turn-{key}"),
            world: World::Main,
            now: LogicalTime::from_millis(10_000),
            consumes: None,
        },
        trace: None,
        seen: SeenRecords::NotGiven,
    })
}

fn refusal_bytes(error: &ActionRefusal<Infallible>) -> TestResult<Vec<u8>> {
    let refusal = error.refusal();
    Ok(canonical_json_exact_of(&refusal)?)
}

fn run_refused(
    host: &mut OracleHost,
    catalog: &TypeCatalog<'_>,
    action: &ActionRoot,
    kind: MutationKind,
    auth: &TestAuth<'_>,
    key: &str,
) -> TestResult<(Vec<u8>, Vec<u8>, String)> {
    let before_len = host.cell.ledger().len();
    let req = make_call(action, kind, "user:uncleared", key)?;
    let pre = preflight_action(host, catalog, &req, auth)
        .err()
        .ok_or("preflight unexpectedly succeeded")?;
    let com = commit_action(host, catalog, &req, auth)
        .err()
        .ok_or("commit unexpectedly succeeded")?;
    assert_eq!(host.cell.ledger().len(), before_len);
    let pre_bytes = refusal_bytes(&pre)?;
    let com_bytes = refusal_bytes(&com)?;
    assert_eq!(pre_bytes, com_bytes);
    Ok((pre_bytes, com_bytes, com.refusal().code))
}

fn verify_cleared_behavior(
    defs: &[ObjectTypeDef],
    catalog: &TypeCatalog<'_>,
    policy: &V2Policy,
    action: &ActionRoot,
    cfg: (SubRule, MutationKind, MarkingMode, HostMode),
) -> TestResult {
    let (_, kind, _, _) = cfg;
    let cleared = TestAuth {
        policy,
        cleared: true,
        hide_doc: false,
    };
    let mut plain_host = seed_host(defs, catalog, policy, cfg, Some(DOC))?;
    let prior_note = if kind == MutationKind::OwnedRowsRemove {
        plain_host
            .read_link_targets(&FactKey::new(DOC, "d1"), "notes", 10, 65_536)?
            .and_then(|targets| targets.into_iter().next())
            .map(|target| target.key.target)
    } else {
        None
    };
    let req = make_call(action, kind, "user:cleared", "k-cleared-plain")?;
    preflight_action(&mut plain_host, catalog, &req, &cleared)?;
    let outcome = commit_action(&mut plain_host, catalog, &req, &cleared)?;
    assert!(matches!(outcome, ActionOutcome::Committed { .. }));
    match kind {
        MutationKind::LinkWrite => {
            let edge = LinkKey::new(FactKey::new(DOC, "d1"), "tag", FactKey::new(TAG, "t1"));
            assert!(plain_host.load_link(&edge)?.exists());
        }
        MutationKind::OwnedRowsRemove => {
            let note_key = prior_note.ok_or("missing seeded note")?;
            let edge = LinkKey::new(FactKey::new(DOC, "d1"), "notes", note_key.clone());
            assert!(!plain_host.load_link(&edge)?.exists());
            assert!(plain_host.load(&note_key)?.exists());
        }
    }
    let mut sealed_host = seed_host(defs, catalog, policy, cfg, Some(SEALED))?;
    let before_len = sealed_host.cell.ledger().len();
    let req = make_call(action, kind, "user:cleared", "k-cleared-sealed")?;
    let pre = preflight_action(&mut sealed_host, catalog, &req, &cleared)
        .err()
        .ok_or("cleared preflight on sealed subtype unexpectedly succeeded")?;
    let com = commit_action(&mut sealed_host, catalog, &req, &cleared)
        .err()
        .ok_or("cleared commit on sealed subtype unexpectedly succeeded")?;
    assert_eq!(refusal_bytes(&pre)?, refusal_bytes(&com)?);
    assert!(matches!(
        com,
        ActionRefusal::V2Refused { ref reason }
            if reason.contains("doesn't state all its change rules")
    ));
    assert_eq!(sealed_host.cell.ledger().len(), before_len);
    Ok(())
}

fn verify_case(
    (rule, kind, note_marked, marking_mode, host_mode, confidential): (
        SubRule,
        MutationKind,
        bool,
        MarkingMode,
        HostMode,
        bool,
    ),
) -> TestResult {
    let (defs, policy) = build_schema(rule, marking_mode, note_marked)?;
    let catalog = TypeCatalog::new(&defs);
    let action = build_action(kind, confidential)?;
    let cfg = (rule, kind, marking_mode, host_mode);
    let uncleared = TestAuth {
        policy: &policy,
        cleared: false,
        hide_doc: false,
    };
    let mut plain_host = seed_host(&defs, &catalog, &policy, cfg, Some(DOC))?;
    let mut sealed_host = seed_host(&defs, &catalog, &policy, cfg, Some(SEALED))?;
    let plain_out = run_refused(
        &mut plain_host,
        &catalog,
        &action,
        kind,
        &uncleared,
        "k-uncleared",
    )?;
    let sealed_out = run_refused(
        &mut sealed_host,
        &catalog,
        &action,
        kind,
        &uncleared,
        "k-uncleared",
    )?;
    let expected_code = if confidential {
        "ifc.v2.flow"
    } else {
        "ifc.v2.uncleared"
    };
    assert_eq!(plain_out.2, expected_code);
    assert_eq!(
        plain_out, sealed_out,
        "subtype leak for {rule:?} {kind:?} note_marked={note_marked} {marking_mode:?} {host_mode:?} confidential={confidential}"
    );
    let hidden = TestAuth {
        policy: &policy,
        cleared: false,
        hide_doc: true,
    };
    let mut absent_host = seed_host(&defs, &catalog, &policy, cfg, None)?;
    let mut hidden_plain = seed_host(&defs, &catalog, &policy, cfg, Some(DOC))?;
    let mut hidden_sealed = seed_host(&defs, &catalog, &policy, cfg, Some(SEALED))?;
    let absent_out = run_refused(&mut absent_host, &catalog, &action, kind, &hidden, "k-hide")?;
    let hidden_plain_out = run_refused(
        &mut hidden_plain,
        &catalog,
        &action,
        kind,
        &hidden,
        "k-hide",
    )?;
    let hidden_sealed_out = run_refused(
        &mut hidden_sealed,
        &catalog,
        &action,
        kind,
        &hidden,
        "k-hide",
    )?;
    assert_eq!(absent_out, hidden_plain_out);
    assert_eq!(absent_out, hidden_sealed_out);
    if !confidential
        && host_mode == HostMode::Polymorphic
        && (kind == MutationKind::LinkWrite || note_marked)
    {
        verify_cleared_behavior(&defs, &catalog, &policy, &action, cfg)?;
    }
    Ok(())
}

#[test]
fn read_by_links_hides_concrete_subtype_from_uncleared_callers() -> TestResult {
    let domain = [
        SubRule::AppendOnly,
        SubRule::FreezingOpen,
        SubRule::FreezingClosed,
    ]
    .into_iter()
    .flat_map(|rule| {
        [
            (MutationKind::LinkWrite, false),
            (MutationKind::OwnedRowsRemove, false),
            (MutationKind::OwnedRowsRemove, true),
        ]
        .into_iter()
        .flat_map(move |(kind, note_marked)| {
            [
                (MarkingMode::SupertypeDeclared, HostMode::Polymorphic),
                (MarkingMode::SupertypeDeclared, HostMode::StrictDeclaredType),
                (MarkingMode::SubtypeDeclared, HostMode::Polymorphic),
                (MarkingMode::SubtypeDeclared, HostMode::StrictDeclaredType),
                (
                    MarkingMode::SubtypeFreezingFieldDeclared,
                    HostMode::Polymorphic,
                ),
                (
                    MarkingMode::SubtypeFreezingFieldDeclared,
                    HostMode::StrictDeclaredType,
                ),
                (MarkingMode::RuntimeOnly, HostMode::Polymorphic),
            ]
            .into_iter()
            .filter(move |(marking, _)| {
                *marking != MarkingMode::SubtypeFreezingFieldDeclared || rule != SubRule::AppendOnly
            })
            .flat_map(move |(marking, host)| {
                [false, true]
                    .into_iter()
                    .map(move |confidential| (rule, kind, note_marked, marking, host, confidential))
            })
        })
    });
    check_oracle(domain, verify_case)
}
