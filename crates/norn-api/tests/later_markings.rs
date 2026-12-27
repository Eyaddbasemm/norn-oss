#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::indexing_slicing,
    missing_docs,
    reason = "property checks over synthetic definitions"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use hegel::generators as gs;
use norn_api::policy::LocalActor;
use norn_api::runtime::{CellRuntime, DEFAULT_LOCAL_CLOCK_MS, HttpRequest};
use norn_cell::engine::NativeEngine;
use norn_cell::{CommitBatch, FactWriteRow, MAIN_WORLD, MarkingReveal};
use serde_json::{Value, json};

use crate::carried_markings::{Failure, filled, holds, kept, opened, settled};
use crate::cell_fixture::{demo_scope, put_row, writes};

const FIRST: &str = "sample.first";
const SECOND: &str = "sample.second";
const ROLES: [&str; 3] = ["clerk", "holder", "reviewer"];
const FIELDS: [(&str, &str, &str, &str); 2] = [
    ("Scan", "Scanned", "graph", "text"),
    ("Card", "Carded", "cost", "integer"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Field,
    Form,
    Type,
    InterfaceField,
    Interface,
}

const PLACES: [Place; 5] = [
    Place::Field,
    Place::Form,
    Place::Type,
    Place::InterfaceField,
    Place::Interface,
];

type Answers = BTreeMap<String, (u16, Value)>;
type Recorded = Vec<BTreeSet<String>>;

fn documents(place: Option<Place>) -> Result<Vec<Value>, Failure> {
    let mut documents: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/later_markings.json"))?;
    for (object, interface, field, kind) in FIELDS {
        let mut mark = |name: &str, path: &str| -> Result<(), Failure> {
            let id = json!(format!("sample.{name}.entity"));
            let part = documents
                .iter_mut()
                .find(|document| document["artifactId"] == id)
                .and_then(|document| document.pointer_mut(path))
                .ok_or_else(|| format!("{name} has no {path}"))?;
            if path.ends_with("/interface") && place == Some(Place::InterfaceField) {
                part["properties"] = json!([{"id": field, "type": {"kind": kind}}]);
                part["properties"][0]["markings"] = json!([SECOND]);
                return Ok(());
            }
            let mut held = part["markings"].as_array().cloned().unwrap_or_default();
            held.push(json!(SECOND));
            part["markings"] = json!(held);
            Ok(())
        };
        let own = "/payload/objectType/properties/0";
        let form = format!("/payload/extensions/norn.v2~11.0.0/object/properties/{field}");
        match place {
            None => {}
            Some(Place::Field) => {
                mark(object, own)?;
                mark(object, &form)?;
            }
            Some(Place::Form) => mark(object, &form)?,
            Some(Place::Type) => mark(object, "/payload/objectType")?,
            Some(Place::Interface | Place::InterfaceField) => {
                mark(interface, "/payload/interface")?;
            }
        }
    }
    Ok(documents)
}

fn evidence(amount: i64) -> String {
    let claim = |id: &str, predicate: &str, value: Value| {
        json!({
            "subjectType": "sample.Scan", "subjectId": "e1", "claimId": id,
            "predicate": predicate, "value": value,
            "sourceRef": {"system": "scanner", "record": "page 1"},
            "confidenceBps": 7800, "evidenceDigest": "page",
            "occurredOn": "2026-03-01T10:00:00Z", "recordedAt": "2026-03-01T10:02:00Z"
        })
    };
    let claims = [
        claim("ref", "reference", json!("p")),
        claim("amount", "amount_minor", json!(amount)),
    ];
    json!({ "claims": claims }).to_string()
}

fn card(cost: i64, tick: u64) -> CommitBatch {
    writes(
        demo_scope().key(),
        DEFAULT_LOCAL_CLOCK_MS.saturating_add(tick),
        vec![put_row(
            "sample.Card",
            "c1",
            [("label", "one".into()), ("cost", cost.into())],
        )],
    )
}

fn told(
    runtime: &CellRuntime<NativeEngine>,
    role: &str,
    path: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let request = HttpRequest {
        method: body.map_or("GET", |_| "POST").to_owned(),
        path: path.to_owned(),
        query: "orgId=org_demo&environmentId=dev".to_owned(),
        headers: BTreeMap::new(),
        body: body.map_or_else(String::new, Value::to_string),
    };
    let roles = vec![role.to_owned(), "member".to_owned()];
    let actor = LocalActor::new(format!("{role}@demo"), roles);
    let answer = runtime.dispatch(&request, Some(&actor));
    let mut told = serde_json::from_str(&answer.body).unwrap_or(Value::String(answer.body));
    if let Some(fields) = told.as_object_mut() {
        let _version = fields.remove("definitionsVersion");
    }
    (answer.status, settled(told))
}

fn asked(runtime: &CellRuntime<NativeEngine>, verbs: &[&str]) -> Result<Answers, Failure> {
    let version = runtime
        .active_definitions_version()
        .map_err(|refusal| refusal.message)?;
    let review = json!({
        "definitionsVersion": version,
        "evidence": {"objectType": "sample.Scan", "key": "e1", "version": 1}
    });
    let mut answers = Answers::new();
    for role in ROLES {
        let record = told(runtime, role, "/v1/objects/sample.Scan/e1", None);
        answers.insert(format!("{role} record"), record);
        for verb in verbs {
            let path = format!("/v2/actions/sample.from_scan/{verb}");
            let answer = told(runtime, role, &path, Some(&review));
            answers.insert(format!("{role} {verb}"), answer);
        }
        let reveal = json!({"property": "cost", "purpose": "audit", "idempotencyKey": role});
        let path = "/v1/objects/sample.Card/c1/reveal";
        let answer = told(runtime, role, path, Some(&reveal));
        answers.insert(format!("{role} reveal"), answer);
    }
    Ok(answers)
}

fn recorded(stored: &Path) -> Result<Recorded, Failure> {
    let entries = kept(stored)?.read().ledger(1)?;
    Ok(entries
        .iter()
        .filter_map(|entry| MarkingReveal::from_ledger_event(&entry.event))
        .filter(|reveal| reveal.actor == "reviewer@demo" && reveal.property == "cost")
        .map(|reveal| reveal.markings.into_iter().collect())
        .collect())
}

fn answers(
    place: Place,
    all_along: bool,
    [amount, cost, next]: [i64; 3],
    saved: bool,
) -> Result<(Answers, Recorded), Failure> {
    let directory = tempfile::tempdir()?;
    let stored = directory.path().join("sample.sqlite");
    let marked = documents(Some(place))?;
    let first = if all_along {
        marked.clone()
    } else {
        documents(None)?
    };
    let mut batch = card(cost, 10);
    batch.writes.extend([
        put_row("sample.Payment", "p", [("allocated", 0_i64.into())]),
        put_row("sample.Scan", "e1", [("graph", evidence(amount).into())]),
    ]);
    filled(&stored, &first, &batch)?;
    if !all_along {
        let before = asked(&opened(&stored, &[])?, &["review"])?;
        for (question, value) in [
            ("reviewer review", amount),
            ("holder reveal", cost),
            ("reviewer reveal", cost),
        ] {
            let (status, answer) = &before[question];
            assert!(holds(answer, value), "{question} {status} {answer}");
        }
        drop(opened(&stored, &marked)?);
    }
    if saved {
        filled(&stored, &[], &card(next, 20))?;
    }
    let runtime = opened(&stored, &[])?;
    let mut answers = asked(&runtime, &["review", "open-review"])?;
    let again = asked(&runtime, &["review"])?;
    answers.extend(
        again
            .into_iter()
            .map(|(question, answer)| (format!("{question} again"), answer)),
    );
    drop(runtime);
    Ok((answers, recorded(&stored)?))
}

fn check(place: Place, values: [i64; 3], saved: bool) -> Result<(), Failure> {
    let [amount, cost, _] = values;
    let (mut later, later_entries) = answers(place, false, values, saved)?;
    let (mut own, own_entries) = answers(place, true, values, saved)?;
    let first = BTreeSet::from([FIRST.to_owned()]);
    let all = BTreeSet::from([FIRST, SECOND].map(str::to_owned));
    assert_eq!(later_entries, [first, all.clone(), all.clone()]);
    assert_eq!(own_entries, [all.clone(), all]);
    for (question, (status, answer)) in &later {
        assert!(
            question.starts_with("reviewer") || values.iter().all(|value| !holds(answer, *value)),
            "{question} {status} {answer}"
        );
    }
    for question in ["reviewer reveal", "reviewer reveal again"] {
        let (status, answer) = &later[question];
        assert!(*status == 200 && holds(answer, cost), "{status} {answer}");
    }
    for question in [
        "reviewer record",
        "reviewer review",
        "reviewer review again",
    ] {
        let (status, answer) = &later[question];
        assert!(!holds(answer, amount), "{question} {status} {answer}");
    }
    if !matches!(place, Place::Type | Place::Interface) {
        let (status, answer) = &later["reviewer open-review"];
        assert!(*status == 200 && holds(answer, amount), "{status} {answer}");
        for (question, opened) in [("reviewer review", false), ("reviewer review again", true)] {
            let (status, answer) = &later[question];
            assert_eq!(answer["protected"]["opened"], opened, "{status} {answer}");
        }
    }
    for answers in [&mut later, &mut own] {
        answers.retain(|question, _| !question.starts_with("reviewer reveal"));
    }
    assert_eq!(later, own);
    Ok(())
}

#[hegel::test(crate::hegel_cases(16))]
fn a_later_marking_covers_reviews_and_repeated_reveals(tc: hegel::TestCase) {
    let place = tc.draw(gs::sampled_from(PLACES.to_vec()));
    let amount = tc.draw(crate::ints(20_000_i64, 40_000));
    let apart = tc.draw(crate::ints(1_000_i64, 9_000));
    let cost = amount.saturating_add(apart);
    let values = [amount, cost, cost.saturating_add(apart)];
    let saved = tc.draw(gs::booleans());
    assert_eq!(
        check(place, values, saved).map_err(|error| error.to_string()),
        Ok(()),
        "{place:?} {values:?} {saved}"
    );
}

fn card_replaced(documents: &[Value]) -> Result<Vec<Value>, Failure> {
    let given = json!(documents).to_string();
    let replaced = given.replace(r#""sample.Card""#, r#""sample.Note""#);
    assert_ne!(given, replaced);
    Ok(serde_json::from_str(&replaced)?)
}

fn card_unmarked(marked: &[Value]) -> Result<Vec<Value>, Failure> {
    let mut returned = marked.to_vec();
    for plain in documents(None)? {
        let id = plain["artifactId"].as_str().unwrap_or_default();
        if ["sample.Card.entity", "sample.Carded.entity"].contains(&id) {
            let held = returned
                .iter_mut()
                .find(|document| document["artifactId"] == plain["artifactId"])
                .ok_or("no card")?;
            *held = plain;
        }
    }
    assert_ne!(returned, marked);
    Ok(returned)
}

fn holds_second(stored: &Path, object: &str) -> Result<bool, Failure> {
    let markings = kept(stored)?.model().definition_markings(object)?;
    Ok(markings.values().flatten().any(|label| label == SECOND))
}

fn answered_for_the_card(place: Place, refused: &str, named: &str) {
    let rule = "install brings back object types with saved versions";
    let own = refused.contains(rule) && refused.contains(named);
    let other = ["removes effective marking", "sample.Scan"];
    let other = other.iter().any(|text| refused.contains(text));
    assert!(own && !other, "{place:?}: {rule} {named}: {refused}");
}

fn without_cost(documents: &[Value]) -> Result<Vec<Value>, Failure> {
    let mut left = documents.to_vec();
    let card = left
        .iter_mut()
        .find(|document| document["artifactId"] == "sample.Card.entity")
        .ok_or("no card")?;
    card.pointer_mut("/payload/objectType/properties")
        .and_then(Value::as_array_mut)
        .ok_or("no fields")?
        .retain(|field| field["id"] != "cost");
    let _cost = card
        .pointer_mut("/payload/extensions/norn.v2~11.0.0/object/properties")
        .and_then(Value::as_object_mut)
        .ok_or("no form")?
        .remove("cost");
    Ok(left)
}

fn returned(place: Place, cost: i64, used: bool) -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let stored = directory.path().join("sample.sqlite");
    let marked = documents(Some(place))?;
    drop(opened(&stored, &documents(None)?)?);
    if used {
        filled(&stored, &[], &card(cost, 10))?;
    }
    drop(opened(&stored, &marked)?);
    if used {
        let removed = FactWriteRow::Delete {
            object_type: "sample.Card".to_owned(),
            key: "c1".to_owned(),
        };
        let time = DEFAULT_LOCAL_CLOCK_MS.saturating_add(20);
        filled(
            &stored,
            &[],
            &writes(demo_scope().key(), time, vec![removed]),
        )?;
    }
    drop(opened(&stored, &card_replaced(&marked)?)?);
    let plain = opened(&stored, &card_unmarked(&marked)?).map(drop);
    if !used {
        plain?;
        let scan = holds_second(&stored, "sample.Scan")?;
        let card = holds_second(&stored, "sample.Card")?;
        assert_eq!((scan, card), (true, false), "{place:?}");
        return Ok(());
    }
    let refused = plain
        .err()
        .ok_or("came back without its marking")?
        .to_string();
    let whole = matches!(place, Place::Type | Place::Interface);
    let at = if whole {
        "sample.Card"
    } else {
        "sample.Card.cost"
    };
    answered_for_the_card(place, &refused, &format!("`{SECOND}` on `{at}`"));
    if place != Place::InterfaceField {
        let refused = opened(&stored, &without_cost(&marked)?)
            .err()
            .ok_or("came back without its marked field")?
            .to_string();
        let named = format!("`sample.Card.cost` with `{FIRST}`");
        answered_for_the_card(place, &refused, &named);
    }
    drop(opened(&stored, &marked)?);
    assert!(holds_second(&stored, "sample.Card")?, "{place:?}");
    let held = kept(&stored)?
        .read()
        .field_and_occurrence_markings(MAIN_WORLD, "sample.Card", "c1", Some(1))?
        .ok_or("no saved version")?;
    let (fields, whole) = held;
    assert!(
        whole.contains(SECOND) || fields["cost"].iter().any(|label| label == SECOND),
        "{fields:?} {whole:?}"
    );
    Ok(())
}

#[hegel::test(crate::hegel_cases(16))]
fn a_type_comes_back_with_its_markings(tc: hegel::TestCase) {
    let place = tc.draw(gs::sampled_from(PLACES.to_vec()));
    let cost = tc.draw(crate::ints(20_000_i64, 40_000));
    let used = tc.draw(gs::booleans());
    assert_eq!(
        returned(place, cost, used).map_err(|error| error.to_string()),
        Ok(()),
        "{place:?} {cost} {used}"
    );
}

fn without_target_marking(documents: &mut [Value]) -> Result<(), Failure> {
    let payment = documents
        .iter_mut()
        .find(|document| document["artifactId"] == "sample.Payment.entity")
        .ok_or("no payment")?;
    for path in [
        "/payload/objectType/properties/0",
        "/payload/extensions/norn.v2~11.0.0/object/properties/allocated",
    ] {
        let _markings = payment
            .pointer_mut(path)
            .and_then(Value::as_object_mut)
            .ok_or("no field")?
            .remove("markings");
    }
    Ok(())
}

fn copied(place: Place, saved: bool, stated: bool) -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let stored = directory.path().join("sample.sqlite");
    let (mut first, mut marked) = (documents(None)?, documents(Some(place))?);
    if !stated {
        without_target_marking(&mut first)?;
        without_target_marking(&mut marked)?;
    }
    let mut batch = card(1, 10);
    if saved {
        let scan = [("graph", evidence(20_000).into())];
        batch.writes.push(put_row("sample.Scan", "e1", scan));
    }
    filled(&stored, &first, &batch)?;
    let runtime = opened(&stored, &[])?;
    let change = json!({ "artifacts": marked });
    let path = "/v1/cell/definitions:plan";
    let (status, answer) = told(&runtime, "admin", path, Some(&change));
    assert_eq!(status, 200, "{answer}");
    let whole = matches!(place, Place::Type | Place::Interface);
    let from = if whole { "" } else { " graph" };
    let named = format!("sample Payment allocated may hold values taken from sample Scan{from} ");
    let text = answer.to_string();
    let told = text.contains("defs marking on copied values") && text.contains(&named);
    assert_eq!(told, saved && !stated, "{answer}");
    Ok(())
}

#[hegel::test(crate::hegel_cases(16))]
fn a_plan_names_the_fields_that_may_hold_marked_values(tc: hegel::TestCase) {
    let place = tc.draw(gs::sampled_from(PLACES.to_vec()));
    let saved = tc.draw(gs::booleans());
    let stated = tc.draw(gs::booleans());
    assert_eq!(
        copied(place, saved, stated).map_err(|error| error.to_string()),
        Ok(()),
        "{place:?} {saved} {stated}"
    );
}

#[cfg(feature = "native")]
fn forget(stored: &Path, lost: i64) -> Result<(), Failure> {
    use norn_cell::StoreOptions;
    use norn_cell::engine::SqlEngine as _;

    NativeEngine::open(stored, StoreOptions::default())?.execute(
        r#"DELETE FROM "_norn_export_journal" WHERE "commit_seq" IN (SELECT "commit_seq"
            FROM "_norn_export_journal" ORDER BY "commit_seq" DESC LIMIT ?1)"#,
        &[lost.into()],
    )?;
    Ok(())
}

#[cfg(feature = "native")]
fn counted(saves: i64, lost: i64) -> Result<Value, Failure> {
    let directory = tempfile::tempdir()?;
    let stored = directory.path().join("sample.sqlite");
    let mut given = documents(None)?;
    for save in 1..=saves {
        let tick = u64::try_from(save)?.saturating_mul(10);
        filled(&stored, &given, &card(save, tick))?;
        given.clear();
    }
    forget(&stored, lost)?;
    let told = norn_api::cell_restore::diagnose_cell(&stored)?;
    let links = told.pointer("/newlyMarkedWithLinks");
    links.cloned().ok_or_else(|| "no links".into())
}

#[cfg(feature = "native")]
#[hegel::test(crate::hegel_cases(12))]
fn links_are_counted_only_in_a_history_that_is_proven_in_full(tc: hegel::TestCase) {
    let saves = tc.draw(crate::ints(1_i64, 3));
    let lost = tc.draw(crate::ints(0_i64, saves));
    let expected = if lost == 0 {
        json!([])
    } else {
        json!({"unreadable":
            "only a part of the cell's history can be proven, so no links are counted"})
    };
    assert_eq!(
        counted(saves, lost).map_err(|error| error.to_string()),
        Ok(expected),
        "{saves} {lost}"
    );
}

#[cfg(feature = "native")]
fn only_in_form(documents: &[Value], undeclared: &BTreeSet<&str>) -> Result<Vec<Value>, Failure> {
    let mut left = documents.to_vec();
    let card = left
        .iter_mut()
        .find(|document| document["artifactId"] == "sample.Card.entity")
        .ok_or("no card")?;
    for (own, form) in [
        (
            "/payload/objectType",
            "/payload/extensions/norn.v2~11.0.0/object",
        ),
        (
            "/payload/objectType/properties/0",
            "/payload/extensions/norn.v2~11.0.0/object/properties/cost",
        ),
    ] {
        let mut held: BTreeSet<String> = BTreeSet::new();
        for path in [own, form] {
            let part = card.pointer_mut(path).and_then(Value::as_object_mut);
            if let Some(markings) = part.ok_or("no part")?.remove("markings") {
                held.extend(serde_json::from_value::<Vec<String>>(markings)?);
            }
        }
        if !held.is_empty() {
            card.pointer_mut(form).ok_or("no form")?["markings"] = json!(held);
        }
    }
    left.iter_mut()
        .find(|document| document["artifactId"] == "sample.markings.entity")
        .and_then(|document| document.pointer_mut("/payload/markings"))
        .and_then(Value::as_array_mut)
        .ok_or("no markings")?
        .retain(|marking| {
            marking["id"]
                .as_str()
                .is_none_or(|id| !undeclared.contains(id))
        });
    left.retain(|document| document.pointer("/payload/markings") != Some(&json!([])));
    Ok(left)
}

#[cfg(feature = "native")]
fn installed_as_given(stored: &Path, documents: &[Value], tick: u64) -> Result<(), Failure> {
    let artifacts: Vec<norn_ir::ArtifactEnvelope> = serde_json::from_value(json!(documents))?;
    let model = norn_api::kernel_set::serving_model(&artifacts)?;
    let canonical = norn_ir::RuntimeValue::from_json(json!(documents))?.canonical_json()?;
    let input = crate::cell_fixture::retained(
        String::from_utf8(canonical)?,
        "as-given",
        DEFAULT_LOCAL_CLOCK_MS.saturating_add(tick),
    );
    let mut store = kept(stored)?;
    let version = store.read().active_definitions_version()?;
    let _installed = store.install_definitions(model, input, version, &demo_scope().key())?;
    Ok(())
}

#[cfg(feature = "native")]
fn listed_again(
    place: Option<Place>,
    undeclared: &BTreeSet<&str>,
    [saved, lost]: [bool; 2],
) -> Result<usize, Failure> {
    use norn_cell::{DroppedMarking, HostStore};

    let directory = tempfile::tempdir()?;
    let stored = directory.path().join("sample.sqlite");
    let first = documents(place)?;
    if saved {
        filled(&stored, &first, &card(1, 10))?;
    } else {
        drop(opened(&stored, &first)?);
    }
    installed_as_given(&stored, &only_in_form(&first, undeclared)?, 20)?;
    if lost {
        forget(&stored, 1)?;
    }
    let told = norn_api::cell_restore::diagnose_cell(&stored)?;
    let told = told.pointer("/markingsToStateAgain").ok_or("not told")?;
    let found = HostStore::diagnose_store(&stored, None)?.markings_to_state_again;
    if lost {
        assert!(found.is_none(), "{found:?}");
        let reason =
            "only a part of the cell's history can be proven, so no earlier markings are compared";
        assert_eq!(told, &json!({"unreadable": reason}));
        return Ok(0);
    }
    let found = found.ok_or("the history isn't proven")??;
    let stated = [
        (FIRST, Some("cost")),
        (SECOND, (place != Some(Place::Type)).then_some("cost")),
    ];
    let expected: BTreeSet<DroppedMarking> = stated
        .into_iter()
        .filter(|(marking, _)| saved && undeclared.contains(marking))
        .filter(|(marking, _)| *marking == FIRST || place.is_some())
        .map(|(marking, property)| DroppedMarking {
            object_type: "sample.Card".to_owned(),
            property: property.map(str::to_owned),
            marking: marking.to_owned(),
        })
        .collect();
    assert_eq!(found, expected, "{place:?} {undeclared:?} {saved}");
    let listed: Value = found
        .iter()
        .map(|entry| {
            json!({
                "objectType": entry.object_type,
                "property": entry.property,
                "marking": entry.marking,
            })
        })
        .collect();
    assert_eq!(told, &listed, "{place:?} {undeclared:?} {saved}");
    Ok(found.len())
}

#[cfg(feature = "native")]
#[test]
fn a_diagnosis_lists_the_markings_to_state_again() -> Result<(), Failure> {
    let places = [
        None,
        Some(Place::Field),
        Some(Place::Form),
        Some(Place::Type),
    ];
    let mut cases = Vec::new();
    for place in places {
        for undeclared in [&[][..], &[FIRST], &[SECOND], &[FIRST, SECOND]] {
            cases.extend([true, false].map(|saved| (place, undeclared, [saved, false])));
        }
    }
    let both = &[FIRST, SECOND][..];
    cases.extend([true, false].map(|saved| (Some(Place::Field), both, [saved, true])));
    let mut with_entries = 0_usize;
    for (place, undeclared, [saved, lost]) in cases {
        let undeclared: BTreeSet<&str> = undeclared.iter().copied().collect();
        let listed = listed_again(place, &undeclared, [saved, lost])
            .map_err(|error| format!("{place:?} {undeclared:?} {saved} {lost}: {error}"))?;
        with_entries = with_entries.saturating_add(usize::from(listed > 0));
    }
    assert_eq!(with_entries, 11);
    Ok(())
}
