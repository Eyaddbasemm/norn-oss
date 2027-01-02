use std::collections::{BTreeMap, BTreeSet};

use norn_checker::{
    DEFAULT_RIPPLE_BUDGET, ImpactKind, RIPPLE_FORMAT, RippleReport, RippleStatus,
    compute_pack_ripple, compute_pack_ripple_with_budget, compute_ripple_effects,
    diff_changed_artifact_ids,
};
use norn_datalog::graph::Budget;
use norn_ir::ArtifactEnvelope;
use norn_testkit::finite::check_property;
use norn_testkit::hegel::generators as gs;
use serde_json::{Value, json};

use crate::checker_fixture::{envelope, hegel};
use crate::ir_fixture::{
    Envelope, demo_scope, dependency, entity, entity_extension, enum_type, interface, lifecycle,
    link, object_type, primitive, primitive_property, property, transition,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn decode_envelope(value: Value) -> TestResult<ArtifactEnvelope> {
    Ok(serde_json::from_value(value)?)
}

fn impact_map(report: &RippleReport) -> BTreeMap<&str, ImpactKind> {
    report
        .ripples
        .iter()
        .map(|entry| (entry.artifact_id.as_str(), entry.impact_kind))
        .collect()
}

fn semantic_v2_pack() -> TestResult<Vec<ArtifactEnvelope>> {
    let markings = decode_envelope(
        Envelope::draft(
            "sample.markings.entity",
            "entity",
            "sample",
            "markings",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "entityVersion": "2.0",
            "markings": [{
                "id": "sample.secret",
                "category": "sample",
                "label": "Secret",
                "severity": "high",
                "mask": { "kind": "redacted" }
            }]
        })),
    )?;

    let property_types = decode_envelope(
        Envelope::draft("sample.types.entity", "entity", "sample", "types", "1.0.0")
            .scoped(demo_scope())
            .payload(json!({
                "entityVersion": "2.0",
                "propertyTypes": [{
                    "name": "sample.code_ref",
                    "type": { "kind": "text" },
                    "markings": ["sample.secret"]
                }]
            })),
    )?;

    let iface = decode_envelope(
        Envelope::draft(
            "sample.Trackable.entity",
            "entity",
            "sample",
            "Trackable",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(interface(json!({
            "name": "sample.Trackable",
            "properties": [primitive_property("tag", "text")]
        }))),
    )?;

    let item = decode_envelope(
        Envelope::draft("sample.Item.entity", "entity", "sample", "Item", "1.0.0")
            .scoped(demo_scope())
            .payload(entity(json!({
                "name": "sample.Item",
                "implements": ["sample.Trackable"],
                "markings": ["sample.secret"],
                "properties": [
                    primitive_property("tag", "text"),
                    property("code", json!({ "kind": "ref", "name": "sample.code_ref" })),
                    property("status", enum_type(&["open", "closed"]))
                ],
                "lifecycles": [lifecycle(
                    "status",
                    &["open"],
                    &["closed"],
                    json!([transition("close", &["open"], "closed")])
                )]
            }))),
    )?;

    let special_item = decode_envelope(
        Envelope::draft(
            "sample.SpecialItem.entity",
            "entity",
            "sample",
            "SpecialItem",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(entity(json!({
            "name": "sample.SpecialItem",
            "extends": "sample.Item",
            "properties": [primitive_property("notes", "text")]
        }))),
    )?;

    let container = decode_envelope(
        Envelope::draft(
            "sample.Container.entity",
            "entity",
            "sample",
            "Container",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(entity(json!({
            "name": "sample.Container",
            "properties": [primitive_property("title", "text")],
            "links": [link("items", "sample.Item", "many", "one")]
        }))),
    )?;

    let extension = decode_envelope(
        Envelope::draft(
            "sample.ItemExt.entity",
            "entity",
            "sample",
            "ItemExt",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(entity_extension(json!({
            "namespace": "ext",
            "target": "sample.Item",
            "properties": [primitive_property("ext__flag", "boolean")]
        }))),
    )?;

    let setting = decode_envelope(
        Envelope::draft(
            "sample.max_limit.setting",
            "setting",
            "sample",
            "max_limit",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "settingVersion": "0.1",
            "settingKey": "sample.max_limit",
            "valueType": "number",
            "value": "10",
            "effectiveFrom": "2026-01-01T00:00:00Z",
            "review": { "state": "draft" },
            "scopeRequired": ["orgId", "environmentId"]
        })),
    )?;

    let action = decode_envelope(
        Envelope::draft(
            "sample.update_item.action",
            "action",
            "sample",
            "update_item",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "actionId": "sample.update_item",
            "scopeRequired": ["orgId", "environmentId"],
            "idempotent": false,
            "ledgered": true,
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "outputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "extensions": {
                "norn.v2/1.0.0": {
                    "action": {
                        "access": "sample.ops_policy",
                        "contract": {
                            "actionId": "sample.update_item",
                            "actionVersion": "2",
                            "bindings": [{
                                "name": "item",
                                "objectType": "sample.Item",
                                "mode": "pin"
                            }]
                        },
                        "writes": [{
                            "binding": "item",
                            "objectType": "sample.Item",
                            "property": "status",
                            "rule": {
                                "ruleId": "sample.update_item.write_status",
                                "ruleVersion": "3",
                                "params": {},
                                "output": { "kind": "enum", "values": ["open", "closed"] },
                                "slice": [{ "name": "item", "objectType": "sample.Item", "key": "triggerObject" }],
                                "program": {
                                    "params": [],
                                    "body": {
                                        "lets": [
                                            { "id": 0, "ty": { "kind": "int", "lo": 0, "hi": 100 }, "op": { "kind": "read-setting", "key": "sample.max_limit" } },
                                            { "id": 1, "ty": { "kind": "enum", "values": ["closed"] }, "op": { "kind": "const", "value": { "kind": "enum", "value": "closed" } } },
                                            { "id": 2, "ty": { "kind": "enum", "values": ["closed"] }, "op": { "kind": "declassify", "rule": "sample.secret/review", "value": 1 } }
                                        ],
                                        "result": 2
                                    }
                                }
                            }
                        }]
                    }
                }
            }
        })),
    )?;

    let law = decode_envelope(
        Envelope::draft(
            "sample.item_check.law",
            "law",
            "sample",
            "item_check",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "id": "sample.item_check",
            "lawVersion": "0.1",
            "subject": "sample.Item",
            "scope": {
                "objectTypes": ["sample.Item"],
                "root": { "id": "sample.Item", "kind": "entity" }
            }
        })),
    )?;

    let derived = decode_envelope(
        Envelope::draft(
            "sample.item_summary.derived",
            "derived",
            "sample",
            "item_summary",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "viewId": "sample.item_summary",
            "from": "sample.Item",
            "joins": [{ "hops": ["holder"], "target": "sample.Container" }],
            "select": [{
                "name": "tag",
                "ty": { "kind": "text", "maxBytes": 64 },
                "value": { "kind": "field", "path": { "property": "tag" } }
            }],
            "defaultLimit": 10,
            "maxLimit": 100,
            "access": "sample.ops_policy"
        })),
    )?;

    let policy = decode_envelope(
        Envelope::draft(
            "sample.ops_policy.policy",
            "policy",
            "sample",
            "ops_policy",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "accessVersion": "0.1",
            "policyId": "sample.ops_policy",
            "rules": [
                {
                    "ruleId": "allow_update",
                    "actions": ["sample.update_item"],
                    "resourceType": "sample.Item",
                    "scope": { "dimensions": ["org", "environment"] },
                    "allOf": [{ "role": { "anyOf": ["operator"] } }]
                },
                {
                    "ruleId": "reveal_secret",
                    "actions": ["norn.reveal"],
                    "resourceType": "norn.Marking",
                    "scope": { "dimensions": ["org", "environment"] },
                    "allOf": [
                        { "role": { "anyOf": ["auditor"] } },
                        { "marking": { "anyOf": ["sample.secret"] } }
                    ]
                }
            ],
            "extensions": {
                "norn.v2/1.0.0": {
                    "goals": [{
                        "goalId": "sample.balance",
                        "access": "sample.ops_policy",
                        "constraints": [{ "on": "sample.Item", "law": "sample.item_check" }],
                        "objectives": [{
                            "id": "count",
                            "view": "sample.item_summary",
                            "column": "tag",
                            "unit": "item",
                            "per": "1",
                            "direction": "max",
                            "weight": 1,
                            "minWeight": 0,
                            "maxWeight": 10
                        }]
                    }]
                }
            }
        })),
    )?;

    let pack = decode_envelope(
        Envelope::draft(
            "sample.bundle.pack",
            "business_pack",
            "sample",
            "bundle",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "packId": "sample.bundle",
            "packVersion": "1.0.0",
            "artifacts": [{
                "artifactId": "sample.Item.entity",
                "kind": "entity",
                "version": "1.0.0"
            }]
        })),
    )?;

    Ok(vec![
        markings,
        property_types,
        iface,
        item,
        special_item,
        container,
        extension,
        setting,
        action,
        law,
        derived,
        policy,
        pack,
    ])
}

#[test]
fn semantic_v2_ripple_traces_all_relations_without_explicit_dependencies() {
    let pack = semantic_v2_pack();
    assert!(pack.is_ok(), "{pack:?}");
    let Ok(pack) = pack else { return };
    assert!(pack.iter().all(|artifact| artifact.dependencies.is_empty()));

    let cases: [(&str, &[(&str, ImpactKind)]); 6] = [
        (
            "sample.Item.entity",
            &[
                ("sample.Item.entity", ImpactKind::DirectChange),
                (
                    "sample.SpecialItem.entity",
                    ImpactKind::SpecializationAffected,
                ),
                (
                    "sample.Container.entity",
                    ImpactKind::SpecializationAffected,
                ),
                ("sample.ItemExt.entity", ImpactKind::SpecializationAffected),
                ("sample.update_item.action", ImpactKind::WriterAffected),
                ("sample.item_check.law", ImpactKind::LawAffected),
                (
                    "sample.item_summary.derived",
                    ImpactKind::ProjectionOrUiAffected,
                ),
                ("sample.ops_policy.policy", ImpactKind::PolicyAffected),
                ("sample.bundle.pack", ImpactKind::SpecializationAffected),
            ],
        ),
        (
            "sample.Trackable.entity",
            &[
                ("sample.Trackable.entity", ImpactKind::DirectChange),
                ("sample.Item.entity", ImpactKind::SpecializationAffected),
                (
                    "sample.SpecialItem.entity",
                    ImpactKind::SpecializationAffected,
                ),
                ("sample.update_item.action", ImpactKind::WriterAffected),
                ("sample.item_check.law", ImpactKind::LawAffected),
                (
                    "sample.item_summary.derived",
                    ImpactKind::ProjectionOrUiAffected,
                ),
                ("sample.ops_policy.policy", ImpactKind::PolicyAffected),
            ],
        ),
        (
            "sample.markings.entity",
            &[
                ("sample.markings.entity", ImpactKind::DirectChange),
                ("sample.types.entity", ImpactKind::SpecializationAffected),
                ("sample.Item.entity", ImpactKind::SpecializationAffected),
                ("sample.update_item.action", ImpactKind::WriterAffected),
                ("sample.ops_policy.policy", ImpactKind::PolicyAffected),
            ],
        ),
        (
            "sample.types.entity",
            &[
                ("sample.types.entity", ImpactKind::DirectChange),
                ("sample.Item.entity", ImpactKind::SpecializationAffected),
                ("sample.update_item.action", ImpactKind::WriterAffected),
            ],
        ),
        (
            "sample.max_limit.setting",
            &[
                ("sample.max_limit.setting", ImpactKind::DirectChange),
                ("sample.update_item.action", ImpactKind::WriterAffected),
                ("sample.ops_policy.policy", ImpactKind::PolicyAffected),
            ],
        ),
        (
            "sample.item_summary.derived",
            &[
                ("sample.item_summary.derived", ImpactKind::DirectChange),
                ("sample.ops_policy.policy", ImpactKind::PolicyAffected),
            ],
        ),
    ];

    check_property(0..cases.len(), |idx| {
        let Some((root, expected)) = cases.get(idx) else {
            return;
        };
        let report = compute_ripple_effects(&pack, &pack, &[(*root).to_owned()]);
        assert_eq!(report.status, RippleStatus::Exact);
        let impacts = impact_map(&report);
        for &(artifact_id, expected_kind) in *expected {
            assert_eq!(
                impacts.get(artifact_id),
                Some(&expected_kind),
                "root={root} artifact={artifact_id} impacts={impacts:?}"
            );
        }
    });
}

#[test]
fn removed_dependency_broken_precision_distinguishes_broken_migrated_and_rehomed() {
    check_property(0_u8..16, |mask| {
        let semantic_mode = (mask & 1) != 0;
        let migrated = (mask & 2) != 0;
        let rehomed = (mask & 4) != 0;
        let include_removed_child = (mask & 8) != 0;

        let provider = envelope(
            "sample.Base.entity",
            "entity",
            &entity(object_type(
                "sample.Base",
                json!([primitive_property("code", "text")]),
            )),
        );

        let before_consumer_val = if semantic_mode {
            Envelope::draft(
                "sample.Consumer.action",
                "action",
                "sample",
                "Consumer",
                "1.0.0",
            )
            .payload(json!({
                "actionId": "sample.consume",
                "scopeRequired": ["orgId"],
                "idempotent": false,
                "ledgered": false,
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "outputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "writes": [{ "entityKind": "sample.Base", "change": "modified" }]
            }))
        } else {
            Envelope::draft(
                "sample.Consumer.action",
                "action",
                "sample",
                "Consumer",
                "1.0.0",
            )
            .depending_on(json!([dependency("sample.Base.entity", "entity", "1.0.0")]))
            .payload(json!({
                "actionId": "sample.consume",
                "scopeRequired": ["orgId"],
                "idempotent": false,
                "ledgered": false,
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "outputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            }))
        };
        let before_consumer = decode_envelope(before_consumer_val);
        assert!(before_consumer.is_ok());
        let Ok(before_consumer) = before_consumer else {
            return;
        };

        let after_consumer_val = if migrated {
            Envelope::draft(
                "sample.Consumer.action",
                "action",
                "sample",
                "Consumer",
                "1.0.0",
            )
            .payload(json!({
                "actionId": "sample.consume",
                "scopeRequired": ["orgId"],
                "idempotent": false,
                "ledgered": false,
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
                "outputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            }))
        } else {
            serde_json::to_value(&before_consumer).unwrap_or(Value::Null)
        };
        let after_consumer = decode_envelope(after_consumer_val);
        assert!(after_consumer.is_ok());
        let Ok(after_consumer) = after_consumer else {
            return;
        };

        let mut before = vec![provider, before_consumer];
        let mut after = vec![after_consumer];

        if include_removed_child {
            let removed_child = envelope(
                "sample.AlsoRemoved.entity",
                "entity",
                &entity(json!({
                    "name": "sample.AlsoRemoved",
                    "extends": "sample.Base",
                    "properties": []
                })),
            );
            before.push(removed_child);
        }

        if rehomed {
            let rehomed_provider = envelope(
                "sample.BaseMoved.entity",
                "entity",
                &entity(object_type(
                    "sample.Base",
                    json!([primitive_property("code", "text")]),
                )),
            );
            after.push(rehomed_provider);
        }

        let report = compute_ripple_effects(&before, &after, &[]);
        assert_eq!(report.status, RippleStatus::Exact);
        let impacts = impact_map(&report);

        assert_eq!(
            impacts.get("sample.Base.entity"),
            Some(&ImpactKind::DirectChange),
            "mask={mask}"
        );
        if include_removed_child {
            assert_eq!(
                impacts.get("sample.AlsoRemoved.entity"),
                Some(&ImpactKind::DirectChange),
                "mask={mask}"
            );
        }

        let expect_broken = !migrated && (!semantic_mode || !rehomed);
        let expected_consumer = if expect_broken {
            ImpactKind::RemovedDependencyBroken
        } else {
            ImpactKind::WriterAffected
        };
        assert_eq!(
            impacts.get("sample.Consumer.action"),
            Some(&expected_consumer),
            "mask={mask} semantic={semantic_mode} migrated={migrated} rehomed={rehomed} impacts={impacts:?}"
        );
    });
}

fn lifecycle_fixture(object_payload: Value) -> TestResult<Vec<ArtifactEnvelope>> {
    let base = decode_envelope(
        Envelope::draft(
            "sample.Ticket.entity",
            "entity",
            "sample",
            "Ticket",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(entity(object_payload)),
    )?;
    let subtype = decode_envelope(
        Envelope::draft(
            "sample.PriorityTicket.entity",
            "entity",
            "sample",
            "PriorityTicket",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(entity(json!({
            "name": "sample.PriorityTicket",
            "extends": "sample.Ticket",
            "properties": [primitive_property("rank", "integer")]
        }))),
    )?;
    let holder = decode_envelope(
        Envelope::draft("sample.Board.entity", "entity", "sample", "Board", "1.0.0")
            .scoped(demo_scope())
            .payload(entity(json!({
                "name": "sample.Board",
                "properties": [primitive_property("title", "text")],
                "links": [link("tickets", "sample.Ticket", "many", "one")]
            }))),
    )?;
    let direct_action = decode_envelope(
        Envelope::draft(
            "sample.advance_ticket.action",
            "action",
            "sample",
            "advance_ticket",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "actionId": "sample.advance_ticket",
            "scopeRequired": ["orgId", "environmentId"],
            "idempotent": false,
            "ledgered": true,
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "outputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "writes": [{ "entityKind": "sample.Ticket", "change": "modified" }]
        })),
    )?;
    let subtype_action = decode_envelope(
        Envelope::draft(
            "sample.escalate_priority.action",
            "action",
            "sample",
            "escalate_priority",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "actionId": "sample.escalate_priority",
            "scopeRequired": ["orgId", "environmentId"],
            "idempotent": false,
            "ledgered": true,
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "outputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "writes": [{ "entityKind": "sample.PriorityTicket", "change": "modified" }]
        })),
    )?;
    let law = decode_envelope(
        Envelope::draft(
            "sample.ticket_valid.law",
            "law",
            "sample",
            "ticket_valid",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "id": "sample.ticket_valid",
            "lawVersion": "0.1",
            "subject": "sample.Ticket"
        })),
    )?;
    let view = decode_envelope(
        Envelope::draft(
            "sample.ticket_view.derived",
            "derived",
            "sample",
            "ticket_view",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "viewId": "sample.ticket_view",
            "from": "sample.Ticket",
            "select": [{
                "name": "status",
                "ty": { "kind": "enum", "values": ["draft", "open", "closed"] },
                "value": { "kind": "field", "path": { "property": "status" } }
            }],
            "defaultLimit": 10,
            "maxLimit": 100
        })),
    )?;
    let policy = decode_envelope(
        Envelope::draft(
            "sample.ticket_access.policy",
            "policy",
            "sample",
            "ticket_access",
            "1.0.0",
        )
        .scoped(demo_scope())
        .payload(json!({
            "accessVersion": "0.1",
            "policyId": "sample.ticket_access",
            "rules": [{
                "ruleId": "read_ticket",
                "actions": ["norn.read"],
                "resourceType": "sample.Ticket",
                "scope": { "dimensions": ["org", "environment"] },
                "allOf": [{ "role": { "anyOf": ["viewer"] } }]
            }]
        })),
    )?;

    Ok(vec![
        base,
        subtype,
        holder,
        direct_action,
        subtype_action,
        law,
        view,
        policy,
    ])
}

#[test]
fn lifecycle_change_triggers_lifecycle_affected_while_non_lifecycle_change_does_not() {
    let base_object = || {
        json!({
            "name": "sample.Ticket",
            "properties": [
                property("status", enum_type(&["draft", "open", "closed"])),
                primitive_property("label", "text")
            ],
            "lifecycles": [{
                "property": "status",
                "initial": ["draft"],
                "terminal": ["closed"],
                "immutable": ["closed"],
                "transitions": [
                    transition("open_up", &["draft"], "open"),
                    transition("finish", &["open"], "closed")
                ]
            }]
        })
    };

    let variants: [(bool, Value); 8] = [
        (
            true,
            json!({
                "name": "sample.Ticket",
                "properties": [
                    property("status", enum_type(&["draft", "open", "paused", "closed"])),
                    primitive_property("label", "text")
                ],
                "lifecycles": [{
                    "property": "status",
                    "initial": ["draft"],
                    "terminal": ["closed"],
                    "immutable": ["closed"],
                    "transitions": [
                        transition("open_up", &["draft"], "open"),
                        transition("finish", &["open"], "closed")
                    ]
                }]
            }),
        ),
        (
            true,
            json!({
                "name": "sample.Ticket",
                "properties": [
                    property("status", enum_type(&["draft", "open", "closed"])),
                    primitive_property("label", "text")
                ],
                "lifecycles": [{
                    "property": "status",
                    "initial": ["draft", "open"],
                    "terminal": ["closed"],
                    "immutable": ["closed"],
                    "transitions": [
                        transition("open_up", &["draft"], "open"),
                        transition("finish", &["open"], "closed")
                    ]
                }]
            }),
        ),
        (
            true,
            json!({
                "name": "sample.Ticket",
                "properties": [
                    property("status", enum_type(&["draft", "open", "closed"])),
                    primitive_property("label", "text")
                ],
                "lifecycles": [{
                    "property": "status",
                    "initial": ["draft"],
                    "terminal": [],
                    "immutable": ["closed"],
                    "transitions": [
                        transition("open_up", &["draft"], "open"),
                        transition("finish", &["open"], "closed")
                    ]
                }]
            }),
        ),
        (
            true,
            json!({
                "name": "sample.Ticket",
                "properties": [
                    property("status", enum_type(&["draft", "open", "closed"])),
                    primitive_property("label", "text")
                ],
                "lifecycles": [{
                    "property": "status",
                    "initial": ["draft"],
                    "terminal": ["closed"],
                    "immutable": ["open", "closed"],
                    "transitions": [
                        transition("open_up", &["draft"], "open"),
                        transition("finish", &["open"], "closed")
                    ]
                }]
            }),
        ),
        (
            true,
            json!({
                "name": "sample.Ticket",
                "properties": [
                    property("status", enum_type(&["draft", "open", "closed"])),
                    primitive_property("label", "text")
                ],
                "lifecycles": [{
                    "property": "status",
                    "initial": ["draft"],
                    "terminal": ["closed"],
                    "immutable": ["closed"],
                    "transitions": [transition("open_up", &["draft"], "open")]
                }]
            }),
        ),
        (
            true,
            json!({
                "name": "sample.Ticket",
                "properties": [
                    property("status", enum_type(&["draft", "open", "closed"])),
                    primitive_property("label", "text")
                ]
            }),
        ),
        (
            false,
            json!({
                "name": "sample.Ticket",
                "description": "Updated metadata only",
                "properties": [
                    property("status", enum_type(&["draft", "open", "closed"])),
                    primitive_property("label", "text"),
                    property("notes", primitive("text"))
                ],
                "lifecycles": [{
                    "property": "status",
                    "initial": ["draft"],
                    "terminal": ["closed"],
                    "immutable": ["closed"],
                    "transitions": [
                        transition("open_up", &["draft"], "open"),
                        transition("finish", &["open"], "closed")
                    ]
                }]
            }),
        ),
        (
            false,
            json!({
                "name": "sample.Ticket",
                "properties": [
                    property("status", enum_type(&["draft", "open", "closed"])),
                    primitive_property("label", "text"),
                    primitive_property("count", "integer")
                ],
                "lifecycles": [{
                    "property": "status",
                    "initial": ["draft"],
                    "terminal": ["closed"],
                    "immutable": ["closed"],
                    "transitions": [
                        transition("open_up", &["draft"], "open"),
                        transition("finish", &["open"], "closed")
                    ]
                }]
            }),
        ),
    ];

    check_property(0..variants.len(), |idx| {
        let Some((is_lifecycle_change, mutated)) = variants.get(idx) else {
            return;
        };
        let before = lifecycle_fixture(base_object());
        let after = lifecycle_fixture(mutated.clone());
        assert!(before.is_ok() && after.is_ok());
        let (Ok(before), Ok(after)) = (before, after) else {
            return;
        };

        let report = compute_pack_ripple(&before, &after);
        assert_eq!(report.status, RippleStatus::Exact);
        assert_eq!(report.roots, vec!["sample.Ticket.entity".to_owned()]);
        let impacts = impact_map(&report);

        assert_eq!(
            impacts.get("sample.Ticket.entity"),
            Some(&ImpactKind::DirectChange)
        );
        assert_eq!(
            impacts.get("sample.Board.entity"),
            Some(&ImpactKind::SpecializationAffected)
        );
        assert_eq!(
            impacts.get("sample.ticket_access.policy"),
            Some(&ImpactKind::PolicyAffected)
        );

        if *is_lifecycle_change {
            assert_eq!(
                impacts.get("sample.PriorityTicket.entity"),
                Some(&ImpactKind::LifecycleAffected),
                "variant={idx} impacts={impacts:?}"
            );
            assert_eq!(
                impacts.get("sample.advance_ticket.action"),
                Some(&ImpactKind::LifecycleAffected),
                "variant={idx} impacts={impacts:?}"
            );
            assert_eq!(
                impacts.get("sample.escalate_priority.action"),
                Some(&ImpactKind::LifecycleAffected),
                "variant={idx} impacts={impacts:?}"
            );
            assert_eq!(
                impacts.get("sample.ticket_valid.law"),
                Some(&ImpactKind::LifecycleAffected),
                "variant={idx} impacts={impacts:?}"
            );
            assert_eq!(
                impacts.get("sample.ticket_view.derived"),
                Some(&ImpactKind::LifecycleAffected),
                "variant={idx} impacts={impacts:?}"
            );
        } else {
            assert_eq!(
                impacts.get("sample.PriorityTicket.entity"),
                Some(&ImpactKind::SpecializationAffected),
                "variant={idx} impacts={impacts:?}"
            );
            assert_eq!(
                impacts.get("sample.advance_ticket.action"),
                Some(&ImpactKind::WriterAffected),
                "variant={idx} impacts={impacts:?}"
            );
            assert_eq!(
                impacts.get("sample.escalate_priority.action"),
                Some(&ImpactKind::WriterAffected),
                "variant={idx} impacts={impacts:?}"
            );
            assert_eq!(
                impacts.get("sample.ticket_valid.law"),
                Some(&ImpactKind::LawAffected),
                "variant={idx} impacts={impacts:?}"
            );
            assert_eq!(
                impacts.get("sample.ticket_view.derived"),
                Some(&ImpactKind::ProjectionOrUiAffected),
                "variant={idx} impacts={impacts:?}"
            );
        }
    });

    check_property(0_u8..2, |removal_flag| {
        let before = lifecycle_fixture(base_object());
        assert!(before.is_ok());
        let Ok(before) = before else { return };
        let after: Vec<ArtifactEnvelope> = if removal_flag == 0 {
            before
                .iter()
                .filter(|art| art.artifact_id != "sample.Ticket.entity")
                .cloned()
                .collect()
        } else {
            let without_lc = json!({
                "name": "sample.Ticket",
                "properties": [
                    property("status", enum_type(&["draft", "open", "closed"])),
                    primitive_property("label", "text")
                ]
            });
            let after_res = lifecycle_fixture(without_lc);
            assert!(after_res.is_ok());
            let Ok(after_res) = after_res else { return };
            after_res
        };
        let report = if removal_flag == 0 {
            compute_pack_ripple(&before, &after)
        } else {
            compute_pack_ripple(&after, &before)
        };
        let impacts = impact_map(&report);
        if removal_flag == 0 {
            assert_eq!(
                impacts.get("sample.advance_ticket.action"),
                Some(&ImpactKind::RemovedDependencyBroken)
            );
            assert_eq!(
                impacts.get("sample.PriorityTicket.entity"),
                Some(&ImpactKind::RemovedDependencyBroken)
            );
        } else {
            assert_eq!(
                impacts.get("sample.advance_ticket.action"),
                Some(&ImpactKind::LifecycleAffected)
            );
        }
    });
}

#[test]
fn pack_ripple_diff_is_reflexive_order_invariant_and_fails_closed_on_budget() {
    let base_pack = semantic_v2_pack();
    assert!(base_pack.is_ok(), "{base_pack:?}");
    let Ok(base_pack) = base_pack else { return };

    hegel(64, |tc| {
        let keep_before = tc.draw(
            gs::vecs(gs::booleans())
                .min_size(base_pack.len())
                .max_size(base_pack.len()),
        );
        let keep_after = tc.draw(
            gs::vecs(gs::booleans())
                .min_size(base_pack.len())
                .max_size(base_pack.len()),
        );
        let mutate_after = tc.draw(
            gs::vecs(gs::booleans())
                .min_size(base_pack.len())
                .max_size(base_pack.len()),
        );
        let reverse_before = tc.draw(gs::booleans());
        let reverse_after = tc.draw(gs::booleans());

        let mut before = Vec::new();
        let mut after = Vec::new();
        let mut expected_changed = BTreeSet::new();

        for (idx, artifact) in base_pack.iter().enumerate() {
            let in_before = keep_before.get(idx).copied().unwrap_or(false);
            let in_after = keep_after.get(idx).copied().unwrap_or(false);
            let mutated = mutate_after.get(idx).copied().unwrap_or(false);

            if in_before {
                before.push(artifact.clone());
            }
            if in_after {
                let mut item = artifact.clone();
                if mutated {
                    item.version = "2.0.0".to_owned();
                }
                after.push(item);
            }
            if in_before != in_after || (in_before && in_after && mutated) {
                expected_changed.insert(artifact.artifact_id.clone());
            }
        }

        assert_eq!(
            diff_changed_artifact_ids(&before, &before),
            Vec::<String>::new()
        );
        let reflexive = compute_pack_ripple(&before, &before);
        assert_eq!(reflexive.status, RippleStatus::Exact);
        assert_eq!(reflexive.roots, Vec::<String>::new());
        assert_eq!(reflexive.ripples, Vec::new());

        let diff_canonical = diff_changed_artifact_ids(&before, &after);
        let expected_vec: Vec<String> = expected_changed.into_iter().collect();
        assert_eq!(diff_canonical, expected_vec);

        let report_canonical = compute_pack_ripple(&before, &after);
        assert_eq!(report_canonical.status, RippleStatus::Exact);
        assert_eq!(report_canonical.roots, expected_vec);
        let json_canonical = report_canonical.to_json_value();
        assert_eq!(
            json_canonical.get("format").and_then(Value::as_str),
            Some(RIPPLE_FORMAT)
        );

        let mut before_perm = before.clone();
        let mut after_perm = after.clone();
        if reverse_before {
            before_perm.reverse();
        }
        if reverse_after {
            after_perm.reverse();
        }
        assert_eq!(
            diff_changed_artifact_ids(&before_perm, &after_perm),
            diff_canonical
        );
        let report_perm = compute_pack_ripple(&before_perm, &after_perm);
        assert_eq!(report_perm, report_canonical);
        assert_eq!(report_perm.to_json_value(), json_canonical);

        if !expected_vec.is_empty() {
            let tight_nodes = compute_pack_ripple_with_budget(
                &before,
                &after,
                Budget {
                    max_nodes: 0,
                    ..DEFAULT_RIPPLE_BUDGET
                },
            );
            assert_eq!(tight_nodes.status, RippleStatus::Unknown);
            assert_eq!(tight_nodes.ripples, Vec::new());
            assert_eq!(
                tight_nodes
                    .budget_exceeded
                    .as_ref()
                    .map(|b| b.resource.as_str()),
                Some("nodes")
            );

            let tight_steps = compute_pack_ripple_with_budget(
                &before,
                &after,
                Budget {
                    max_steps: 0,
                    ..DEFAULT_RIPPLE_BUDGET
                },
            );
            assert_eq!(tight_steps.status, RippleStatus::Unknown);
            assert_eq!(tight_steps.ripples, Vec::new());
            assert_eq!(
                tight_steps
                    .budget_exceeded
                    .as_ref()
                    .map(|b| b.resource.as_str()),
                Some("steps")
            );
        }
    });
}
