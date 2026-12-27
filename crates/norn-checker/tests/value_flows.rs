#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "property checks over synthetic definitions"
)]

use std::collections::{BTreeMap, BTreeSet};

use norn_checker::v2_ext::codes::IFC_FLOW;
use norn_checker::v2_ext::value_flows::{MarkedPlace, ValueFlows};
use norn_checker::v2_ext::{self, EXTENSION_KEY};
use norn_ir::{ArtifactEnvelope, MarkingId};
use norn_testkit::hegel::{TestCase, generators as gs};
use serde_json::{Value, json};

use crate::checker_fixture::{hegel, ints};

const SLIP: &str = "sample.Slip";
const NARROW: &str = "sample.Narrow";
const TAG: &str = "sample.Tag";
const ADDED: &str = "m.added";
const OTHER: &str = "m.other";
const SLIP_FIELDS: [&str; 2] = ["a", "b"];
const TAG_FIELDS: [&str; 2] = ["g", "h"];
const TARGETS: [(&str, &str, &str); 3] = [("t", TAG, "g"), ("t", TAG, "h"), ("s", SLIP, "b")];

type Places = BTreeSet<MarkedPlace>;

#[derive(Debug, Clone)]
enum Rule {
    Read(Value),
    Choose([Value; 3]),
    Release(&'static str, Value),
}

fn path(tc: &TestCase) -> Value {
    tc.draw(gs::sampled_from(vec![
        json!({"alias": "s", "property": "a"}),
        json!({"alias": "s", "property": "b"}),
        json!({"alias": "t", "property": "g"}),
        json!({"alias": "t", "property": "h"}),
        json!({"alias": "s", "hops": ["next"], "property": "h"}),
    ]))
}

fn rule(tc: &TestCase) -> Rule {
    match tc.draw(ints(0_u8, 3)) {
        0 => Rule::Choose([path(tc), path(tc), path(tc)]),
        1 => Rule::Release(tc.draw(gs::sampled_from(vec![ADDED, OTHER])), path(tc)),
        _ => Rule::Read(path(tc)),
    }
}

fn number() -> Value {
    json!({"kind": "int", "lo": 0, "hi": 9})
}

fn slice(entries: &[(&str, &str)]) -> Value {
    entries
        .iter()
        .map(|(name, object)| json!({"key": "triggerObject", "name": name, "objectType": object}))
        .collect()
}

fn program(id: &str, output: &Value, slice: &Value, lets: &Value, result: usize) -> Value {
    json!({
        "ruleId": id, "ruleVersion": "3", "params": {}, "output": output, "slice": slice,
        "program": {"params": [], "body": {"lets": lets, "result": result}}
    })
}

fn read(id: usize, path: &Value) -> Value {
    json!({"id": id, "op": {"kind": "read", "path": path}, "ty": number()})
}

fn lets(rule: &Rule) -> (Value, usize) {
    match rule {
        Rule::Read(path) => (json!([read(0, path)]), 0),
        Rule::Release(marking, path) => {
            let release = json!({
                "id": 1, "ty": number(),
                "op": {"kind": "declassify", "rule": format!("{marking}/audit"), "value": 0}
            });
            (json!([read(0, path), release]), 1)
        }
        Rule::Choose([when, then, otherwise]) => {
            let three = json!({"kind": "int", "lo": 3, "hi": 3});
            let above = json!({"kind": "bin", "fun": "gt", "lhs": 0, "rhs": 1});
            let choice = json!({
                "kind": "if", "cond": 2, "then": {"lets": [read(3, then)], "result": 3},
                "otherwise": {"lets": [read(4, otherwise)], "result": 4}
            });
            let lets = json!([
                read(0, when),
                {"id": 1, "op": {"kind": "const", "value": {"kind": "int", "value": 3}}, "ty": three},
                {"id": 2, "op": above, "ty": {"kind": "bool"}},
                {"id": 5, "op": choice, "ty": number()}
            ]);
            (lets, 5)
        }
    }
}

fn object(name: &str, fields: &[&str], marked: &Places) -> Value {
    let markings = |place: &MarkedPlace| {
        if marked.contains(place) {
            vec![ADDED]
        } else {
            Vec::new()
        }
    };
    let properties: Vec<Value> = fields
        .iter()
        .map(|field| {
            json!({
                "id": field, "type": {"kind": "integer"}, "constraints": {"min": "0", "max": "9"},
                "markings": markings(&MarkedPlace::field(name, field))
            })
        })
        .collect();
    json!({"name": name, "properties": properties, "markings": markings(&MarkedPlace::whole(name))})
}

fn artifacts(rules: &[Rule], ordered: bool, marked: &Places) -> Vec<ArtifactEnvelope> {
    let mark = |id: &str| {
        json!({
            "id": id, "label": id, "category": "m", "severity": "high",
            "mask": {"kind": "redacted"}
        })
    };
    let mut slip = object(SLIP, &SLIP_FIELDS, marked);
    slip["links"] = json!([{
        "id": "next", "target": TAG,
        "cardinality": {"from": "many", "required": true, "to": "one"}
    }]);
    let mut narrow = object(NARROW, &[], marked);
    narrow["extends"] = json!(SLIP);
    let mut tag = object(TAG, &TAG_FIELDS, marked);
    if ordered {
        let own = |property: &str| json!({"alias": "self", "property": property});
        let within = json!({
            "id": 2, "ty": {"kind": "bool"},
            "op": {"kind": "bin", "fun": "le", "lhs": 0, "rhs": 1}
        });
        let lets = json!([read(0, &own("g")), read(1, &own("h")), within]);
        let own = slice(&[("self", TAG)]);
        tag["invariants"] = json!([{
            "id": "ordered", "classification": "integrity", "message": "ordered failed",
            "rule": program("ordered", &json!({"kind": "bool"}), &own, &lets, 2)
        }]);
    }
    let bound = slice(&[("s", SLIP), ("t", TAG)]);
    let writes: Vec<Value> = rules
        .iter()
        .zip(TARGETS)
        .map(|(rule, (binding, object, property))| {
            let id = format!("sample.copy.write.{binding}.{property}");
            let (lets, result) = lets(rule);
            json!({
                "binding": binding, "objectType": object, "property": property,
                "rule": program(&id, &number(), &bound, &lets, result)
            })
        })
        .collect();
    let bindings = json!([
        {"mode": "pin", "name": "s", "objectType": SLIP},
        {"mode": "pin", "name": "t", "objectType": TAG}
    ]);
    let action = json!({
        "access": "sample.desk", "scope": ["org", "environment"], "slice": bound, "writes": writes,
        "contract": {"actionId": "sample.copy", "actionVersion": "2", "bindings": bindings}
    });
    let release = json!({
        "ruleId": "declassify_auditor", "resourceType": "norn.Marking",
        "actions": ["norn.declassify"], "scope": {"dimensions": ["org", "environment"]},
        "allOf": [{"role": {"anyOf": ["auditor"]}}, {"marking": {"anyOf": [ADDED, OTHER]}}]
    });
    let entity = |part: &str, held: &Value| json!({"entityVersion": "2.0", (part): held});
    [
        (
            "entity",
            entity("markings", &json!([mark(ADDED), mark(OTHER)])),
        ),
        ("entity", entity("objectType", &slip)),
        ("entity", entity("objectType", &narrow)),
        ("entity", entity("objectType", &tag)),
        (
            "action",
            json!({
                "actionId": "sample.copy", "ledgered": true, "idempotent": false,
                "scopeRequired": ["orgId", "environmentId"],
                "extensions": {(EXTENSION_KEY): {"action": action}}
            }),
        ),
        (
            "policy",
            json!({"accessVersion": "0.1", "policyId": "sample.desk", "rules": [release]}),
        ),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (kind, payload))| {
        serde_json::from_value(json!({
            "irVersion": "0.1", "artifactId": format!("sample.D{index}.{kind}"), "kind": kind,
            "namespace": "sample", "name": format!("D{index}"), "version": "1.0.0",
            "lifecycle": "draft", "scope": {}, "dependencies": [],
            "provenance": {"source": "authoring_sdk"}, "payload": payload
        }))
        .expect("a generated artifact")
    })
    .collect()
}

fn refused(artifacts: &[ArtifactEnvelope]) -> Places {
    v2_ext::check(artifacts, &[])
        .into_iter()
        .filter(|finding| finding.code.as_str() == IFC_FLOW)
        .filter_map(|finding| {
            let pointer = finding.span?.pointer;
            let (_, write) = pointer.split_once("/action/writes/")?;
            let index: usize = write.split('/').next()?.parse().ok()?;
            let (_, object, property) = TARGETS[index];
            Some(MarkedPlace::field(object, property))
        })
        .collect()
}

fn listed(flows: &ValueFlows, seed: &MarkedPlace, marked: &Places) -> Places {
    let added = MarkingId(ADDED.to_owned());
    let own = |of: &str| {
        let fields = if of == TAG { TAG_FIELDS } else { SLIP_FIELDS };
        let of = of.to_owned();
        let whole = MarkedPlace::whole(&of);
        let fields = fields.map(|field| MarkedPlace::field(&of, field));
        fields.into_iter().chain([whole])
    };
    let now: BTreeMap<MarkedPlace, BTreeSet<MarkingId>> = [SLIP, NARROW, TAG]
        .into_iter()
        .flat_map(own)
        .map(|place| {
            let whole = MarkedPlace::whole(&place.object_type);
            let holds = marked.contains(&place) || marked.contains(&whole) || place == *seed;
            let held = holds.then(|| added.clone());
            (place, held.into_iter().collect())
        })
        .collect();
    let seeds = BTreeMap::from([(seed.clone(), BTreeSet::from([added]))]);
    let found = flows.reached(&seeds, &now);
    assert!(found.iter().all(|copy| copy.from == *seed), "{found:?}");
    found.into_iter().map(|copy| copy.to).collect()
}

fn the_list_agrees_with_the_flow_check(tc: &TestCase) {
    let rules: Vec<Rule> = (0..tc.draw(ints(1_usize, TARGETS.len())))
        .map(|_| rule(tc))
        .collect();
    let ordered = tc.draw(gs::booleans());
    let whole = tc.draw(gs::booleans());
    let kept = tc.draw(gs::booleans());
    let already: Places = kept
        .then(|| MarkedPlace::field(TAG, "h"))
        .into_iter()
        .collect();
    let before = artifacts(&rules, ordered, &Places::new());
    assert_eq!(refused(&before), Places::new(), "{rules:?} {ordered}");
    let seed = if whole {
        MarkedPlace::whole(SLIP)
    } else {
        MarkedPlace::field(SLIP, "a")
    };
    let mut marked = Places::from([seed.clone()]);
    let mut expected = Places::new();
    loop {
        let more = refused(&artifacts(&rules, ordered, &marked));
        let known = marked.len();
        marked.extend(more.iter().cloned());
        expected.extend(more);
        if marked.len() == known {
            break;
        }
    }
    let mut held = already.clone();
    held.insert(seed.clone());
    expected.retain(|place| {
        !held.contains(place) && !held.contains(&MarkedPlace::whole(&place.object_type))
    });
    let mut flows = ValueFlows::default();
    flows.add(&before);
    assert_eq!(flows.unread(), &BTreeSet::new());
    let named = listed(&flows, &seed, &held);
    let declared: Places = named
        .iter()
        .filter(|place| place.object_type != NARROW)
        .cloned()
        .collect();
    assert_eq!(
        declared, expected,
        "{rules:?} {ordered} {seed:?} {already:?}"
    );
    if !whole {
        let narrow = MarkedPlace::field(NARROW, "a");
        assert_eq!(listed(&flows, &narrow, &already), named, "{rules:?}");
    }
}

#[test]
fn copies_are_listed_exactly_where_the_flow_check_would_refuse_them() {
    hegel(300, |tc| the_list_agrees_with_the_flow_check(&tc));
}

fn derived_fields_carry_on(tc: &TestCase) {
    let source = tc.draw(gs::sampled_from(vec!["a", "b", "sum", "number"]));
    let applied = tc.draw(gs::booleans());
    let earlier = tc.draw(gs::booleans());
    let own = json!({"alias": "self", "property": "a"});
    let given = Rule::Read(json!({"alias": "s", "property": source}));
    let mut given: Vec<Value> = artifacts(&[given], false, &Places::new())
        .iter()
        .map(|artifact| serde_json::to_value(artifact).expect("a written artifact"))
        .collect();
    let slip = &mut given[1]["payload"]["objectType"];
    slip["identity"] = json!([{
        "name": "numbered", "properties": ["number"],
        "namingSeries": {
            "pattern": "{a}-{###}", "timezone": "UTC", "scopeFields": ["a"],
            "resetPolicy": "never", "gapPolicy": "gapless_within_commit"
        }
    }]);
    let sum = json!({
        "id": "sum", "type": {"kind": "integer"},
        "computed": {"params": [], "body": {"lets": [read(0, &own)], "result": 0}}
    });
    let fields = slip["properties"].as_array_mut().expect("its fields");
    fields.extend([sum, json!({"id": "number", "type": {"kind": "text"}})]);
    if earlier {
        let action = &mut given[4]["payload"];
        let form = action.as_object_mut().expect("an action");
        if tc.draw(gs::booleans()) {
            form.insert("extensions".to_owned(), json!({(EXTENSION_KEY): {}}));
        } else {
            form.remove("extensions");
        }
        form.insert(
            "writes".to_owned(),
            json!([{"change": "modified", "entityKind": TAG}]),
        );
    }
    let given: Vec<ArtifactEnvelope> =
        serde_json::from_value(json!(given)).expect("changed artifacts");
    let mut flows = ValueFlows::default();
    flows.add(&given);
    let unread = earlier.then(|| "sample.copy".to_owned());
    assert_eq!(flows.unread(), &unread.into_iter().collect());
    let added = BTreeSet::from([MarkingId(ADDED.to_owned())]);
    let seed = MarkedPlace::field(SLIP, "a");
    let target = MarkedPlace::field(TAG, "g");
    let mut now = BTreeMap::from([(seed.clone(), added.clone())]);
    now.insert(target.clone(), BTreeSet::new());
    for field in ["sum", "number"] {
        let held = applied.then(|| added.clone());
        now.insert(MarkedPlace::field(SLIP, field), held.unwrap_or_default());
    }
    let found = flows.reached(&BTreeMap::from([(seed, added)]), &now);
    let named: Places = found.into_iter().map(|copy| copy.to).collect();
    let mut expected = Places::new();
    if !applied {
        expected.extend(["sum", "number"].map(|field| MarkedPlace::field(SLIP, field)));
    }
    if !earlier && source != "b" {
        expected.insert(target);
    }
    assert_eq!(named, expected, "{source} {applied} {earlier}");
}

#[test]
fn copies_of_derived_fields_are_listed() {
    hegel(64, |tc| derived_fields_carry_on(&tc));
}
