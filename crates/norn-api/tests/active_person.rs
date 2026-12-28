#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::indexing_slicing,
    missing_docs,
    reason = "a complete check over synthetic definitions"
)]

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use hegel::generators as gs;
use norn_api::authz::ReadCapability;
use norn_api::cell_restore::{ExportSights, backup_cell, restore_cell, restore_export};
use norn_api::live::{CHANGES_PROTOCOL, LiveReads, LiveSession, Outgoing};
use norn_api::object_query::ObjectQueryParams;
use norn_api::object_routes::{ObjectAccess, get_object_query, get_queried_object};
use norn_api::policy::{LocalActor, PolicyObjectAccess, with_actor};
use norn_api::refusal::Refusal;
use norn_api::route_table::{ROUTE_TABLE, is_public_health};
use norn_api::runtime::{CellRuntime, DEFAULT_LOCAL_CLOCK_MS, HttpRequest, LocalCellPacks};
use norn_api::scope::CellScope;
use norn_cell::engine::{NativeEngine, SqlEngine, SqlValue};
use norn_cell::engine_release::{EngineStamp, MEMBERSHIP_VERSION, StoredVersion, stored_version};
use norn_cell::{CellError, EmergencyAccess, FactWriteRow, ObjectRecord, StoreOptions, day_in};
use norn_checker::{EntityArtifactSetContext, check_artifact_set};
use norn_ir::{ArtifactEnvelope, RuntimeValue};
use norn_kernel::authz::{AccessRequest, ActorKind};
use norn_kernel::{FactExpectation, FactKey, FactVersion};
use serde_json::{Value, json};

use crate::carried_markings::{Failure, filled, kept, opened};
use crate::cell_fixture::{demo_query, demo_scope, put_row, writes};
use crate::query_support::governed::commit_owned;

const MEMBER: &str = "sample.Member";
const ZONE: &str = "Africa/Cairo";
const DAY_MS: u64 = 86_400_000;
const EIGHT_HOURS_MS: u64 = 28_800_000;
const STATUSES: [Option<&str>; 3] = [Some("active"), Some("suspended"), None];
const DAYS: [Option<Day>; 4] = [
    None,
    Some(Day::Yesterday),
    Some(Day::Today),
    Some(Day::Tomorrow),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Day {
    Yesterday,
    Today,
    Tomorrow,
}

impl Day {
    fn text(self) -> Result<String, Failure> {
        let now = DEFAULT_LOCAL_CLOCK_MS;
        let at = match self {
            Self::Yesterday => now.saturating_sub(DAY_MS),
            Self::Today => now,
            Self::Tomorrow => now.saturating_add(DAY_MS),
        };
        Ok(day_in(at, ZONE)?)
    }
}

#[derive(Debug, Clone, Copy)]
struct Held {
    status: Option<&'static str>,
    from: Option<Day>,
    until: Option<Day>,
}

impl Held {
    const ACTIVE: Self = Self {
        status: Some("active"),
        from: None,
        until: None,
    };
    const SUSPENDED: Self = Self {
        status: Some("suspended"),
        ..Self::ACTIVE
    };

    fn every() -> Vec<Self> {
        let mut every = Vec::new();
        for status in STATUSES {
            for from in DAYS {
                every.extend(DAYS.map(|until| Self {
                    status,
                    from,
                    until,
                }));
            }
        }
        every
    }

    fn counts(self) -> bool {
        self.status == Some("active")
            && self.from.is_none_or(|first| first <= Day::Today)
            && self.until.is_none_or(|last| last >= Day::Today)
    }

    fn row(self, key: &str, subject: &str) -> Result<FactWriteRow, Failure> {
        let mut values: BTreeMap<String, RuntimeValue> = BTreeMap::from([
            ("person".to_owned(), subject.into()),
            ("role".to_owned(), "clerk".into()),
        ]);
        if let Some(status) = self.status {
            values.insert("status".to_owned(), status.into());
        }
        for (name, day) in [("starts", self.from), ("ends", self.until)] {
            if let Some(day) = day {
                values.insert(name.to_owned(), day.text()?.as_str().into());
            }
        }
        Ok(FactWriteRow::Put {
            object_type: MEMBER.to_owned(),
            key: key.to_owned(),
            values,
        })
    }
}

fn artifact(id: &str, kind: &str, name: &str, version: &str, payload: &Value) -> Value {
    json!({
        "irVersion": "0.1", "artifactId": id, "kind": kind, "namespace": "sample",
        "name": name, "version": version, "lifecycle": "draft", "dependencies": [],
        "scope": {"orgId": "org_demo", "environmentId": "dev"},
        "provenance": {"source": "authoring_sdk"}, "payload": payload
    })
}

fn declaration(version: &str, active: &[&str], keepers: &[&str], free: &[&str]) -> Value {
    artifact(
        "sample.members.membership",
        "membership",
        "members",
        version,
        &json!({
            "membershipVersion": "0.1", "objectType": MEMBER, "subject": "person",
            "status": "status", "active": active, "from": "starts", "until": "ends",
            "timezone": ZONE, "keepers": {"property": "role", "anyOf": keepers},
            "withoutRecord": free
        }),
    )
}

fn documents() -> Result<Vec<Value>, Failure> {
    let mut documents: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/later_markings.json"))?;
    let property = |id: &str, kind: &str| json!({"id": id, "type": {"kind": kind}});
    let optional = |id: &str, kind: &str| json!({"id": id, "type": {"kind": kind}, "constraints": {"nullable": true}});
    documents.push(artifact(
        "sample.Member.entity",
        "entity",
        "Member",
        "1.0.0",
        &json!({"entityVersion": "2.0", "objectType": {
            "name": MEMBER,
            "properties": [
                property("person", "text"), property("role", "text"), optional("status", "text"),
                optional("starts", "date"), optional("ends", "date")
            ]
        }}),
    ));
    let free = ["service:importer"];
    documents.push(declaration("1.0.0", &["active"], &["keeper"], &free));
    Ok(documents)
}

fn roles() -> Vec<String> {
    ["owner", "admin", "clerk", "holder", "reviewer"]
        .map(str::to_owned)
        .into()
}

fn person(name: &str) -> LocalActor {
    LocalActor::new(format!("user:{name}"), roles())
}

fn key(name: &str, responsible: Option<&str>) -> LocalActor {
    LocalActor {
        actor_kind: ActorKind::Service,
        responsible: responsible.map(|name| format!("user:{name}")),
        ..LocalActor::new(format!("service:{name}"), roles()).with_auth_method("api_key")
    }
}

fn keeper(name: &str) -> FactWriteRow {
    FactWriteRow::Put {
        object_type: MEMBER.to_owned(),
        key: name.to_owned(),
        values: BTreeMap::from([
            ("person".to_owned(), format!("user:{name}").as_str().into()),
            ("role".to_owned(), "keeper".into()),
            ("status".to_owned(), "active".into()),
        ]),
    }
}

fn callers(rows: &mut Vec<FactWriteRow>) -> Result<Vec<(LocalActor, bool)>, Failure> {
    let mut callers = vec![
        (person("kept"), true),
        (person("stranger"), false),
        (key("alone", None), false),
        (key("importer", None), true),
        (key("led-by-a-stranger", Some("stranger")), false),
        (person("twice"), true),
    ];
    rows.push(keeper("kept"));
    rows.push(Held::SUSPENDED.row("twice-1", "user:twice")?);
    rows.push(Held::ACTIVE.row("twice-2", "user:twice")?);
    for (index, held) in Held::every().into_iter().enumerate() {
        let name = format!("p{index}");
        rows.push(held.row(&name, &format!("user:{name}"))?);
        callers.push((person(&name), held.counts()));
        callers.push((key(&format!("led-{index}"), Some(&name)), held.counts()));
        let own = format!("own-{index}");
        rows.push(held.row(&own, &format!("service:{own}"))?);
        callers.push((key(&own, Some("kept")), held.counts()));
    }
    Ok(callers)
}

fn routes() -> Vec<(&'static str, String)> {
    ROUTE_TABLE
        .iter()
        .filter(|route| {
            route.template != "/v1/openapi.json" && !is_public_health(route.method, route.template)
        })
        .map(|route| {
            let path = [
                ("{type}", "sample.Card"),
                ("{viewId}", "sample.all"),
                ("{goalId}", "sample.goal"),
                ("{actionId}", "sample.from_scan"),
                ("{org}", "org_demo"),
                ("{env}", "dev"),
                ("{repo}", "main"),
                ("{id}", "c1"),
            ]
            .into_iter()
            .fold(route.template.to_owned(), |path, (name, value)| {
                path.replace(name, value)
            });
            (route.method, path)
        })
        .collect()
}

fn asked<E: SqlEngine>(
    runtime: &CellRuntime<E>,
    actor: Option<&LocalActor>,
    (method, path): (&str, &str),
) -> (u16, Value) {
    let request = HttpRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        query: "orgId=org_demo&environmentId=dev".to_owned(),
        headers: BTreeMap::new(),
        body: if method == "GET" { "" } else { "{}" }.to_owned(),
    };
    let answer = runtime.dispatch(&request, actor);
    let told: Value = serde_json::from_str(&answer.body).unwrap_or(Value::Null);
    (answer.status, told["code"].clone())
}

fn followed(
    runtime: &CellRuntime<NativeEngine>,
    actor: &LocalActor,
) -> Result<LiveSession, String> {
    LiveSession::admitted(Some(CHANGES_PROTOCOL), Some(actor.clone()), runtime)
        .map_err(|refusal| refusal.code)
}

fn entries(stored: &Path) -> Result<Vec<EmergencyAccess>, Failure> {
    let ledger = kept(stored)?.read().ledger(1)?;
    Ok(ledger
        .iter()
        .filter_map(|entry| EmergencyAccess::from_ledger_event(&entry.event))
        .collect())
}

fn saved(stored: &Path) -> Result<u64, Failure> {
    Ok(kept(stored)?.read().snapshot_version()?.0)
}

#[test]
fn only_a_record_in_force_opens_the_workspace() -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let stored = directory.path().join("sample.sqlite");
    let card = || {
        let values = [("label", "one".into()), ("cost", 5_i64.into())];
        put_row("sample.Card", "c1", values)
    };
    let mut rows = vec![card()];
    let callers = callers(&mut rows)?;
    let time = DEFAULT_LOCAL_CLOCK_MS.saturating_add(10);
    filled(
        &stored,
        &documents()?,
        &writes(demo_scope().key(), time, rows),
    )?;
    let before = saved(&stored)?;
    let runtime = opened(&stored, &[])?;
    let refused = (403, json!("authz.no_active_access"));
    let cards = ("GET", "/v1/objects/sample.Card");
    let routes = routes();
    for (actor, allowed) in &callers {
        let who = format!("{} {:?}", actor.user_id, actor.responsible);
        let admission = runtime.admission(Some(&actor.clone().attested()));
        assert_eq!(admission.is_ok(), *allowed, "{who}");
        let told = followed(&runtime, actor).err();
        let wanted = (!allowed).then(|| "authz.no_active_access".to_owned());
        assert_eq!(told, wanted, "{who}");
        if *allowed {
            assert_eq!(
                asked(&runtime, Some(actor), cards),
                (200, Value::Null),
                "{who}"
            );
        } else {
            for (method, path) in &routes {
                let told = asked(&runtime, Some(actor), (method, path));
                assert_eq!(told, refused, "{who} {method} {path}");
            }
        }
    }
    for (method, path) in &routes {
        let told = asked(&runtime, None, (method, path));
        assert_eq!(told, refused, "nobody {method} {path}");
    }
    drop(runtime);
    assert_eq!(saved(&stored)?, before);
    assert_eq!(callers.iter().filter(|(_, allowed)| *allowed).count(), 30);
    let empty = directory.path().join("empty.sqlite");
    filled(
        &empty,
        &documents()?,
        &writes(demo_scope().key(), time, vec![card()]),
    )?;
    let runtime = opened(&empty, &[])?;
    let owner = person("first");
    let clerk = LocalActor::new(owner.user_id.clone(), roles().split_off(2));
    let shown = (200, Value::Null);
    for (actor, wanted) in [(&owner, &shown), (&clerk, &refused), (&owner, &shown)] {
        assert_eq!(&asked(&runtime, Some(actor), cards), wanted, "{actor:?}");
    }
    Ok(())
}

fn narrower_members() -> Result<Vec<Value>, Failure> {
    let mut documents = documents()?;
    for document in &mut documents {
        if document["kind"] == "membership" || document["name"] == "Member" {
            document["scope"] = json!({"orgId": "org_demo"});
        }
        if document["name"] == "Scan" {
            document["payload"]["objectType"]["extends"] = json!(MEMBER);
            document["payload"]["extensions"]["norn.v2/1.0.0"]["object"]["extends"] = json!(MEMBER);
        }
    }
    let rules = rules_of(&mut documents)?;
    let mut read = rules
        .iter()
        .find(|rule| rule["resourceType"] == "sample.Card")
        .ok_or("no rule for cards")?
        .clone();
    read["resourceType"] = json!(MEMBER);
    read["ruleId"] = json!("read_members");
    rules.push(read);
    Ok(documents)
}

#[test]
fn an_account_with_a_record_of_its_own_never_follows_its_responsible_person() -> Result<(), Failure>
{
    let directory = tempfile::tempdir()?;
    let documents = narrower_members()?;
    let (declared, undeclared) = documents.split_last().ok_or("no declaration")?;
    let mut rows = vec![keeper("kept")];
    let mut accounts = vec![(key("without-a-record", Some("kept")), true)];
    for (kind, object_type) in [("member", MEMBER), ("scan", "sample.Scan")] {
        for (state, held) in [("active", Held::ACTIVE), ("ended", Held::SUSPENDED)] {
            let name = format!("{kind}-{state}");
            let mut row = held.row(&name, &format!("service:{name}"))?;
            if let FactWriteRow::Put {
                object_type: stored_as,
                values,
                ..
            } = &mut row
                && object_type != MEMBER
            {
                object_type.clone_into(stored_as);
                let _none = values.insert("graph".to_owned(), "one".into());
            }
            rows.push(row);
            let allowed = object_type == MEMBER && held.counts();
            accounts.push((key(&name, Some("kept")), allowed));
        }
    }
    let time = DEFAULT_LOCAL_CLOCK_MS.saturating_add(10);
    let members = writes(demo_scope().key(), time, rows);
    let with = directory.path().join("with.sqlite");
    let without = directory.path().join("without.sqlite");
    filled(&with, &documents, &members)?;
    filled(&without, undeclared, &members)?;
    let (installed, planning) = (opened(&with, &[])?, opened(&without, &[])?);
    for (account, allowed) in &accounts {
        let who = &account.user_id;
        let told = asked(
            &installed,
            Some(account),
            ("GET", "/v1/objects/sample.Card"),
        );
        let wanted = if *allowed {
            (200, Value::Null)
        } else {
            (403, json!("authz.no_active_access"))
        };
        assert_eq!(told, wanted, "{who}");
        let (status, plan) = planned(&planning, account, std::slice::from_ref(declared));
        let wanted = if *allowed {
            (200, Value::Null)
        } else {
            (409, json!("membership.installer_without_access"))
        };
        assert_eq!((status, plan["code"].clone()), wanted, "{who} {plan}");
    }
    Ok(())
}

struct Counting {
    inner: NativeEngine,
    asked: Rc<Cell<usize>>,
}

impl SqlEngine for Counting {
    forward_engine_metadata!();
    fn execute(&self, sql: &str, params: &[SqlValue]) -> Result<(), CellError> {
        self.inner.execute(sql, params)
    }
    fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Vec<SqlValue>>, CellError> {
        self.asked.set(self.asked.get().saturating_add(1));
        self.inner.query(sql, params)
    }
    fn transaction<T, X: From<CellError>>(&self, f: impl FnOnce() -> Result<T, X>) -> Result<T, X> {
        self.inner.transaction(f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Current {
    Nothing,
    InForce,
    SetAside,
    Damaged,
}

#[derive(Debug, Clone, Copy)]
struct Kept {
    split: bool,
    current: Current,
    first: bool,
}

impl Kept {
    fn documents(self) -> Result<Vec<Value>, Failure> {
        let mut documents = narrower_members()?;
        if !self.split {
            return Ok(documents);
        }
        let at = documents
            .iter()
            .position(|document| document["name"] == "Member")
            .ok_or("no member type")?;
        let mut party = documents[at].clone();
        party["artifactId"] = json!("sample.Party.entity");
        party["name"] = json!("Party");
        party["payload"]["objectType"]["name"] = json!("sample.Party");
        let member = &mut documents[at]["payload"]["objectType"];
        member["extends"] = json!("sample.Party");
        let own = member["properties"]
            .as_array_mut()
            .ok_or("no properties")?
            .split_off(2);
        party["payload"]["objectType"]["properties"] = member["properties"].take();
        member["properties"] = json!(own);
        documents.insert(at, party);
        Ok(documents)
    }

    const fn key(self) -> &'static str {
        if self.first { "a" } else { "z" }
    }

    fn rows(self, ended: &[Held]) -> Result<Vec<FactWriteRow>, Failure> {
        let mut rows = vec![keeper("kept")];
        for (at, held) in ended.iter().enumerate() {
            rows.push(held.row(&format!("m{at}"), "user:reader")?);
        }
        if self.current != Current::Nothing {
            let mut row = Held::ACTIVE.row(self.key(), "user:reader")?;
            if let FactWriteRow::Put {
                object_type,
                values,
                ..
            } = &mut row
                && self.current == Current::SetAside
            {
                "sample.Scan".clone_into(object_type);
                let _none = values.insert("graph".to_owned(), "one".into());
            }
            rows.push(row);
        }
        Ok(rows)
    }

    fn told(self, ended: &[Held]) -> Result<((u16, Value), usize), Failure> {
        let directory = tempfile::tempdir()?;
        let stored = directory.path().join("sample.sqlite");
        let time = DEFAULT_LOCAL_CLOCK_MS.saturating_add(10);
        let members = writes(demo_scope().key(), time, self.rows(ended)?);
        filled(&stored, &self.documents()?, &members)?;
        let count = Rc::new(Cell::new(0));
        let engine = Counting {
            inner: NativeEngine::open(&stored, StoreOptions::default())?,
            asked: Rc::clone(&count),
        };
        let packs = LocalCellPacks {
            base_artifacts: &[],
            app_artifacts: &[],
        };
        let runtime =
            CellRuntime::open_engine(engine, demo_scope(), DEFAULT_LOCAL_CLOCK_MS, &packs, None)
                .map_err(|error| format!("{error:?}"))?;
        if self.current == Current::Damaged {
            NativeEngine::open(&stored, StoreOptions::default())?.execute(
                "DELETE FROM \"o:sample.Member\" WHERE \"_id\"=?1",
                &[SqlValue::Text(self.key().to_owned())],
            )?;
        }
        let cards = ("GET", "/v1/objects/sample.Card");
        let reader = person("reader");
        let first = asked(&runtime, Some(&reader), cards);
        count.set(0);
        let again = asked(&runtime, Some(&reader), cards);
        assert_eq!(first, again);
        Ok((again, count.get()))
    }
}

#[hegel::test(crate::hegel_cases(16))]
fn ended_records_change_neither_the_answer_nor_the_number_of_queries(tc: hegel::TestCase) {
    let kept = Kept {
        split: tc.draw(gs::booleans()),
        current: tc.draw(gs::sampled_from(vec![
            Current::Nothing,
            Current::InForce,
            Current::SetAside,
            Current::Damaged,
        ])),
        first: tc.draw(gs::booleans()),
    };
    let ended: Vec<Held> = Held::every()
        .into_iter()
        .filter(|held| !held.counts())
        .collect();
    let records = || -> Vec<Held> {
        let count = tc.draw(crate::ints(1_usize, 24));
        (0..count)
            .map(|_| tc.draw(gs::sampled_from(ended.clone())))
            .collect()
    };
    let (some, others) = (records(), records());
    let told = |ended: &[Held]| kept.told(ended).map_err(|error| error.to_string());
    let answer = match kept.current {
        Current::InForce => (200, Value::Null),
        Current::Damaged if kept.split => (500, json!("host.error")),
        Current::Nothing | Current::SetAside | Current::Damaged => {
            (403, json!("authz.no_active_access"))
        }
    };
    let alone = told(&[]);
    assert_eq!(
        alone.as_ref().map(|(told, _)| told),
        Ok(&answer),
        "{kept:?}"
    );
    assert_eq!(told(&some), alone, "{kept:?} {some:?}");
    assert_eq!(told(&others), alone, "{kept:?} {others:?}");
}

struct EndedDuring {
    stored: PathBuf,
    step: usize,
    steps: AtomicUsize,
    failed: Mutex<Option<String>>,
}

impl EndedDuring {
    fn end(&self) -> Result<(), Failure> {
        let rows = vec![
            Held::SUSPENDED.row("m1", "user:reader")?,
            put_row(
                "sample.Card",
                "c1",
                [("label", "after".into()), ("cost", 5_i64.into())],
            ),
        ];
        let time = DEFAULT_LOCAL_CLOCK_MS.saturating_add(20);
        let batch = writes(demo_scope().key(), time, rows);
        drop(commit_owned(kept(&self.stored)?, &batch)?);
        Ok(())
    }
}

impl ObjectAccess for EndedDuring {
    fn access(
        &self,
        scope: &CellScope,
        actor: &str,
        capability: ReadCapability,
        object_type: &str,
        row: Option<&ObjectRecord>,
    ) -> Result<AccessRequest, Refusal> {
        PolicyObjectAccess.access(scope, actor, capability, object_type, row)
    }

    fn is_row_independent_mapping(&self) -> bool {
        true
    }

    fn within_snapshot(&self) {
        if self.steps.fetch_add(1, Ordering::Relaxed) == self.step
            && let Err(error) = self.end()
            && let Ok(mut failed) = self.failed.lock()
        {
            *failed = Some(error.to_string());
        }
    }
}

#[test]
fn access_that_ends_during_a_read_never_shows_what_was_saved_with_its_end() -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let full = directory.path().join("full.sqlite");
    let card = [("label", "before".into()), ("cost", 5_i64.into())];
    let rows = vec![
        keeper("kept"),
        Held::ACTIVE.row("m1", "user:reader")?,
        put_row("sample.Card", "c1", card),
    ];
    let time = DEFAULT_LOCAL_CLOCK_MS.saturating_add(10);
    let batch = writes(demo_scope().key(), time, rows);
    filled(&full, &documents()?, &batch)?;
    let reader = person("reader");
    for listed in [false, true] {
        let mut told = BTreeSet::new();
        for step in 0..64 {
            let stored = directory.path().join(format!("{listed}-{step}.sqlite"));
            CellRuntime::backup_file(&full, &stored).map_err(|refusal| refusal.message)?;
            let runtime = opened(&stored, &[])?;
            let access = EndedDuring {
                stored,
                step,
                steps: AtomicUsize::new(0),
                failed: Mutex::default(),
            };
            let (host, scope, who) = (runtime.host(), demo_query(), Some(reader.user_id.as_str()));
            let answer = with_actor(Some(&reader), || {
                if listed {
                    let query = ObjectQueryParams::default();
                    get_object_query(host, &scope, who, "sample.Card", &query, &access)
                        .map(|page| json!(page.records))
                } else {
                    get_queried_object(host, &scope, who, "sample.Card", "c1", &access)
                        .map(|record| json!([record.as_inner()]))
                }
            });
            let answer = match answer {
                Ok(records) => records[0]["values"]["label"]
                    .as_str()
                    .ok_or("no label")?
                    .to_owned(),
                Err(refusal) => refusal.code,
            };
            assert_eq!(access.failed.lock().as_deref().ok(), Some(&None));
            let ended = access.steps.load(Ordering::Relaxed) > step;
            told.insert((ended, answer));
            let card = ("GET", "/v1/objects/sample.Card/c1");
            let next = asked(&runtime, Some(&reader), card);
            let refused = (403, json!("authz.no_active_access"));
            let shown = (200, Value::Null);
            assert_eq!(next, if ended { refused } else { shown }, "step {step}");
            if !ended {
                break;
            }
        }
        let answers = |of: &[(bool, &str)]| -> BTreeSet<(bool, String)> {
            of.iter()
                .map(|(ended, answer)| (*ended, (*answer).to_owned()))
                .collect()
        };
        let met = answers(&[(false, "before"), (true, "authz.no_active_access")]);
        assert!(met.is_subset(&told), "{told:?}");
        let mut allowed = met;
        allowed.extend(answers(&[
            (true, "before"),
            (true, "object.snapshot_moved"),
        ]));
        assert!(told.is_subset(&allowed), "{told:?}");
    }
    Ok(())
}

fn copied(stored: &Path) -> Result<Vec<(&'static str, PathBuf)>, Failure> {
    let beside = |name: &str| stored.with_file_name(name);
    let copies = ["file", "cell", "export", "fork"].map(|name| (name, beside(name)));
    let [(_, file), (_, cell), (_, export), (_, fork)] = &copies;
    CellRuntime::backup_file(stored, file).map_err(|refusal| refusal.message)?;
    let _cell = restore_cell(stored, cell, &beside("staging"), None, false)?;
    let folder = beside("backup");
    let _backup = backup_cell(stored, &folder, None, None)?;
    let _export = restore_export(&folder, export, None, ExportSights::Without)?;
    let store = kept(stored)?;
    let head = store.verified_head()?;
    store.fork("trial", &head)?.backup_to_file(fork)?;
    Ok(copies.into())
}

#[test]
fn every_copy_of_a_workspace_opens_to_the_same_people() -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let stored = directory.path().join("sample.sqlite");
    let mut rows = Vec::new();
    let callers = callers(&mut rows)?;
    let time = DEFAULT_LOCAL_CLOCK_MS.saturating_add(10);
    filled(
        &stored,
        &documents()?,
        &writes(demo_scope().key(), time, rows),
    )?;
    let mut workspaces = copied(&stored)?;
    workspaces.push(("original", stored));
    let closed = (403, json!("authz.no_active_access"));
    let cards = ("GET", "/v1/objects/sample.Card");
    for (copy, path) in workspaces {
        let StoredVersion::Stamped(stamp) = stored_version(&NativeEngine::open_read_only(&path)?)?
        else {
            return Err(format!("{copy} has no engine stamp").into());
        };
        let stamp: EngineStamp = serde_json::from_str(&stamp)?;
        assert_eq!(stamp.storage, MEMBERSHIP_VERSION, "{copy}");
        let runtime = opened(&path, &[])?;
        for (actor, allowed) in &callers {
            let who = format!("{copy} {} {:?}", actor.user_id, actor.responsible);
            let admission = runtime.admission(Some(&actor.clone().attested()));
            assert_eq!(admission.is_ok(), *allowed, "{who}");
            let wanted = if *allowed {
                (200, Value::Null)
            } else {
                closed.clone()
            };
            assert_eq!(asked(&runtime, Some(actor), cards), wanted, "{who}");
        }
        assert_eq!(asked(&runtime, None, cards), closed, "{copy}");
        drop(runtime);
        for successor in [None, Some("next")] {
            let mut rows = vec![Held::SUSPENDED.row("kept", "user:kept")?];
            rows.extend(successor.map(keeper));
            let batch = writes(demo_scope().key(), time.saturating_add(10), rows);
            let told = commit_owned(kept(&path)?, &batch)
                .err()
                .map(|refusal| refusal.to_string());
            let last = told.as_deref().map(|told| told.contains("LastKeeper"));
            assert_eq!(
                last,
                successor.is_none().then_some(true),
                "{copy}: {told:?}"
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fields {
    Open,
    ReadByReviewers,
    Marked(usize),
    MarkedWhenSaved,
}

fn member_place(at: usize) -> String {
    ["/0", "/1", "/2", "/3", "/4"].get(at).map_or_else(
        || "/payload/objectType".to_owned(),
        |property| format!("/payload/objectType/properties{property}"),
    )
}

fn planned(
    runtime: &CellRuntime<NativeEngine>,
    actor: &LocalActor,
    artifacts: &[Value],
) -> (u16, Value) {
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/v1/cell/definitions:plan".to_owned(),
        query: "orgId=org_demo&environmentId=dev".to_owned(),
        headers: BTreeMap::new(),
        body: json!({"artifacts": artifacts}).to_string(),
    };
    let answer = runtime.dispatch(&request, Some(actor));
    let told = serde_json::from_str(&answer.body).unwrap_or(Value::Null);
    (answer.status, told)
}

#[test]
fn a_declaration_reads_no_protected_field() -> Result<(), Failure> {
    let kinds = [
        Fields::Open,
        Fields::ReadByReviewers,
        Fields::MarkedWhenSaved,
    ];
    for fields in kinds.into_iter().chain((0..6).map(Fields::Marked)) {
        let directory = tempfile::tempdir()?;
        let stored = directory.path().join("sample.sqlite");
        let mut documents = documents()?;
        let _declaration = documents.pop();
        if let Fields::Marked(at) = fields {
            documents
                .last_mut()
                .and_then(|member| member.pointer_mut(&member_place(at)))
                .ok_or("no such place")?["markings"] = json!(["sample.first"]);
        }
        let rules = rules_of(&mut documents)?;
        let mut read = rules
            .iter()
            .find(|rule| rule["resourceType"] == "sample.Card")
            .ok_or("no rule for cards")?
            .clone();
        read["resourceType"] = json!(MEMBER);
        read["ruleId"] = json!("read_members");
        if fields == Fields::ReadByReviewers {
            read["allOf"] = json!([{"role": {"anyOf": ["reviewer"]}}]);
        }
        rules.push(read);
        let mut rows = Vec::new();
        let _callers = callers(&mut rows)?;
        rows.truncate(1);
        let time = DEFAULT_LOCAL_CLOCK_MS.saturating_add(10);
        let card = put_row(
            "sample.Card",
            "c1",
            [("label", "one".into()), ("cost", 5_i64.into())],
        );
        let cards = writes(demo_scope().key(), time, vec![card]);
        filled(&stored, &documents, &cards)?;
        let mut members = writes(demo_scope().key(), time.saturating_add(1), rows);
        if fields == Fields::MarkedWhenSaved {
            members.marking_reads = vec![FactExpectation {
                key: FactKey::new("sample.Card", "c1"),
                expected: FactVersion(1),
            }];
        }
        drop(commit_owned(kept(&stored)?, &members)?);
        let runtime = opened(&stored, &[])?;
        for (named, trusted) in [(roles(), true), (roles()[..3].to_vec(), false)] {
            let caller = LocalActor::new("user:owner", named);
            let told = |role: &str| {
                let declared = declaration("1.0.0", &["active"], &[role], &["user:owner"]);
                planned(&runtime, &caller, &[declared])
            };
            let (right, wrong) = (told("keeper"), told("somebody"));
            let who = format!("{fields:?} trusted {trusted}: {right:?} {wrong:?}");
            let open = fields == Fields::Open || (trusted && !matches!(fields, Fields::Marked(_)));
            if open {
                assert_eq!((right.0, wrong.0), (200, 409), "{who}");
                assert_eq!(wrong.1["code"], "membership.last_keeper", "{who}");
            } else {
                assert!(right.0 != 200 && right == wrong, "{who}");
                if !matches!(fields, Fields::Marked(_)) {
                    let refused = (403, json!("membership.confidential_records"));
                    assert_eq!((right.0, right.1["code"].clone()), refused, "{who}");
                }
            }
        }
    }
    Ok(())
}

fn rules_of(documents: &mut [Value]) -> Result<&mut Vec<Value>, Failure> {
    Ok(documents
        .iter_mut()
        .find(|document| document["kind"] == "policy")
        .and_then(|policy| policy.pointer_mut("/payload/rules"))
        .and_then(Value::as_array_mut)
        .ok_or("no rules")?)
}

fn audit_rule() -> Value {
    json!({
        "actions": ["norn.audit"], "allOf": [{"role": {"anyOf": ["reviewer"]}}],
        "resourceType": "norn.Activity", "ruleId": "audit",
        "scope": {"dimensions": ["org", "environment"]}
    })
}

#[test]
fn a_plan_names_people_only_to_an_auditor_who_reads_their_records() -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let stored = directory.path().join("sample.sqlite");
    let mut documents: Vec<Value> = serde_json::from_str(include_str!("fixtures/members.json"))?;
    let rules = rules_of(&mut documents)?;
    rules
        .iter_mut()
        .find(|rule| rule["ruleId"] == "read_Member")
        .ok_or("no rule for members")?["allOf"] = json!([{"role": {"anyOf": ["holder"]}}]);
    rules.push(audit_rule());
    documents.push(declaration("1.0.0", &["active"], &["keeper"], &[]));
    let mut rows = vec![
        put_row("sample.Card", "c1", [("label", "one".into())]),
        Held::ACTIVE.row("ben", "user:ben")?,
    ];
    rows.push(put_row(
        MEMBER,
        "ada",
        [
            ("person", "user:ada".into()),
            ("role", "keeper".into()),
            ("status", "active".into()),
        ],
    ));
    let time = DEFAULT_LOCAL_CLOCK_MS.saturating_add(10);
    filled(&stored, &documents, &writes(demo_scope().key(), time, rows))?;
    let runtime = opened(&stored, &[])?;
    let body = json!({
        "ids": {"card": "c1"}, "input": {"label": "user:ada"}, "idempotencyKey": "ben"
    });
    let done = posted(
        &runtime,
        &person("ben"),
        "/v2/actions/sample.relabel",
        &body,
    )?;
    assert_eq!(done.0, 200, "{done:?}");
    let mut next = declaration("1.0.1", &["user:ada"], &["user:ada"], &[]);
    let payload = next["payload"].as_object_mut().ok_or("no payload")?;
    let _dates = (payload.remove("from"), payload.remove("until"));
    payload.insert("objectType".to_owned(), json!("sample.Card"));
    payload.insert("subject".to_owned(), json!("label"));
    payload.insert("status".to_owned(), json!("label"));
    payload["keepers"]["property"] = json!("label");
    for audits in [false, true] {
        for reads in [false, true] {
            let roles = [
                Some("admin"),
                Some("clerk"),
                audits.then_some("reviewer"),
                reads.then_some("holder"),
            ];
            let roles = roles.into_iter().flatten().map(str::to_owned).collect();
            let caller = LocalActor::new("user:ada", roles);
            let (status, plan) = planned(&runtime, &caller, std::slice::from_ref(&next));
            assert_eq!(status, 200, "{plan}");
            let told = plan.to_string();
            let named = told.contains("defs.access_ends") && told.contains("user:ben");
            assert_eq!(named, audits && reads, "{audits} {reads} {told}");
            assert!(named || !told.contains("user:ben"), "{told}");
        }
    }
    Ok(())
}

type Finding = (String, String, Option<String>);

fn membership_faults(own: &[Value], base: &[Value]) -> Result<BTreeSet<Finding>, Failure> {
    let decoded = |documents: &[Value]| -> Result<Vec<ArtifactEnvelope>, Failure> {
        Ok(serde_json::from_value(json!(documents))?)
    };
    let context = EntityArtifactSetContext {
        registry: &BTreeSet::new(),
        base: &decoded(base)?,
        tenant: None,
    };
    let found = check_artifact_set(&decoded(own)?, &context);
    Ok(found
        .into_iter()
        .filter(|found| found.code.as_str().starts_with("membership."))
        .map(|found| {
            let place = found.span.map(|span| span.pointer);
            (found.code.as_str().to_owned(), found.message, place)
        })
        .collect())
}

fn member_forms() -> Result<Vec<(Option<Value>, bool)>, Failure> {
    let documents = documents()?;
    let member = documents.iter().rev().nth(1).ok_or("no member type")?;
    let mut forms = vec![(Some(member.clone()), true), (None, false)];
    let mut status = |values: Value, fits: bool| -> Result<(), Failure> {
        let mut form = member.clone();
        let kind = json!({"kind": "enum", "values": values});
        *form
            .pointer_mut(&format!("{}/type", member_place(2)))
            .ok_or("no such place")? = kind;
        forms.push((Some(form), fits));
        Ok(())
    };
    status(json!([{"value": "active"}, {"value": "ended"}]), true)?;
    status(json!([{"value": "ended"}]), false)?;
    for at in 0..5 {
        let mut dropped = member.clone();
        dropped
            .pointer_mut("/payload/objectType/properties")
            .and_then(Value::as_array_mut)
            .ok_or("no properties")?
            .remove(at);
        let mut marked = member.clone();
        let mut counted = member.clone();
        for (form, name, value) in [
            (&mut marked, "markings", json!(["sample.first"])),
            (&mut counted, "type", json!({"kind": "integer"})),
        ] {
            form.pointer_mut(&member_place(at)).ok_or("no such place")?[name] = value;
        }
        forms.extend([dropped, marked, counted].map(|form| (Some(form), false)));
    }
    Ok(forms)
}

#[test]
fn a_declaration_is_judged_alike_however_the_set_is_split() -> Result<(), Failure> {
    let mut others = documents()?;
    let declared = others.pop().ok_or("no declaration")?;
    let _member = others.pop();
    for (member, fits) in member_forms()? {
        let parts = [
            vec![declared.clone()],
            member.into_iter().collect(),
            others.clone(),
        ];
        let judged = |own: [bool; 3]| {
            let side = |wanted: bool| -> Vec<Value> {
                let held = parts.iter().zip(own).filter(|(_, own)| *own == wanted);
                held.flat_map(|(part, _)| part.clone()).collect()
            };
            membership_faults(&side(true), &side(false))
        };
        let whole = judged([true; 3])?;
        assert_eq!(whole.is_empty(), fits, "{whole:?}");
        for mask in 0..8_u8 {
            let own = [1, 2, 4].map(|part| mask & part != 0);
            assert_eq!(judged(own)?, whole, "{own:?}");
        }
    }
    Ok(())
}

#[test]
fn reviewed_evidence_never_says_who_has_access() -> Result<(), Failure> {
    let mut documents = documents()?;
    let _declaration = documents.pop();
    let review = "/payload/extensions/norn.v2~11.0.0/action/review/subjectType";
    let reviewed: BTreeSet<String> = documents
        .iter()
        .filter_map(|document| document.pointer(review)?.as_str().map(str::to_owned))
        .collect();
    let directory = tempfile::tempdir()?;
    let runtime = opened(&directory.path().join("sample.sqlite"), &documents)?;
    let mut refused = BTreeSet::new();
    for held in documents.iter().filter_map(|document| {
        let held = document.pointer("/payload/objectType")?;
        (!held.is_null()).then_some(held)
    }) {
        for property in held["properties"].as_array().into_iter().flatten() {
            if property["type"]["kind"] != "text" {
                continue;
            }
            let mut declared = declaration("1.0.0", &["active"], &["keeper"], &["user:owner"]);
            let payload = declared["payload"].as_object_mut().ok_or("no payload")?;
            let _dates = (payload.remove("from"), payload.remove("until"));
            payload.insert("objectType".to_owned(), held["name"].clone());
            payload.insert("subject".to_owned(), property["id"].clone());
            payload.insert("status".to_owned(), property["id"].clone());
            payload["keepers"]["property"] = property["id"].clone();
            let told = planned(&runtime, &person("owner"), std::slice::from_ref(&declared));
            let name = held["name"].as_str().ok_or("no name")?.to_owned();
            assert_eq!(told.0 == 200, !reviewed.contains(&name), "{told:?}");
            let (actions, mut rest): (Vec<Value>, Vec<Value>) = documents
                .iter()
                .cloned()
                .partition(|document| document["kind"] == "action");
            rest.push(declared.clone());
            let whole = [documents.clone(), vec![declared.clone()]].concat();
            for (own, base) in [
                (vec![declared], documents.clone()),
                (actions, rest),
                (whole.clone(), Vec::new()),
                (Vec::new(), whole),
            ] {
                let found = membership_faults(&own, &base)?;
                let fits = !found
                    .iter()
                    .any(|(code, ..)| code == "membership.validation.invalid_declaration");
                assert_eq!(fits, !reviewed.contains(&name), "{name}");
            }
            if told.0 != 200 {
                refused.insert(name);
            }
        }
    }
    assert_eq!(refused, reviewed);
    Ok(())
}

fn check_emergency(
    (person_id, operator, reason): (&str, &str, &str),
    mut waits: Vec<u64>,
) -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let stored = directory.path().join("sample.sqlite");
    let mut rows = Vec::new();
    let _callers = callers(&mut rows)?;
    let kept_only = rows.into_iter().take(1).collect();
    let time = DEFAULT_LOCAL_CLOCK_MS.saturating_add(10);
    filled(
        &stored,
        &documents()?,
        &writes(demo_scope().key(), time, kept_only),
    )?;
    let named = [
        person("stranger"),
        person("other"),
        key("alone", None),
        key("led-by-a-stranger", Some("stranger")),
        LocalActor {
            actor_kind: ActorKind::Service,
            ..person("stranger")
        },
    ];
    let cards = ("GET", "/v1/objects/sample.Card");
    let answers = |runtime: &CellRuntime<NativeEngine>, open: bool| {
        for actor in &named {
            let let_in =
                open && actor.actor_kind == ActorKind::User && actor.user_id == "user:stranger";
            let wanted = if let_in { 200 } else { 403 };
            let (status, _) = asked(runtime, Some(actor), cards);
            assert_eq!(status, wanted, "{} {:?}", actor.user_id, actor.actor_kind);
        }
    };
    let runtime = opened(&stored, &[])?;
    answers(&runtime, false);
    let stated = |text: &str| !text.trim().is_empty() && !text.contains('\n');
    let complete = person_id == "user:stranger" && stated(operator) && stated(reason);
    let entry = runtime.open_in_emergency(person_id, operator, reason).ok();
    assert_eq!(entry.is_some(), complete);
    answers(&runtime, complete);
    if let Some(entry) = &entry {
        assert_eq!(entry.until.saturating_sub(entry.from), EIGHT_HOURS_MS);
        let again = runtime.open_in_emergency("user:other", "operator", "a second person");
        assert!(again.is_err());
        waits.sort_unstable();
        for wait in waits {
            let _now = runtime.advance_clock_to(entry.from.saturating_add(wait));
            answers(&runtime, wait < EIGHT_HOURS_MS);
        }
    }
    drop(runtime);
    assert_eq!(entries(&stored)?, Vec::from_iter(entry));
    answers(&opened(&stored, &[])?, false);
    Ok(())
}

#[hegel::test(crate::hegel_cases(24))]
fn an_emergency_start_lets_one_person_in_until_it_ends(tc: hegel::TestCase) {
    let person = tc.draw(gs::sampled_from(vec![
        "user:stranger",
        "user:stranger",
        "user:stranger",
        "user:",
        "service:alone",
    ]));
    let texts = vec![
        "locked out",
        "locked out",
        "locked out",
        "",
        " ",
        "locked\nout",
    ];
    let operator = tc.draw(gs::sampled_from(texts.clone()));
    let reason = tc.draw(gs::sampled_from(texts));
    let edge = EIGHT_HOURS_MS.saturating_sub(1);
    let mut waits = vec![edge, EIGHT_HOURS_MS];
    waits.push(tc.draw(crate::ints(0, EIGHT_HOURS_MS.saturating_mul(2))));
    assert_eq!(
        check_emergency((person, operator, reason), waits).map_err(|error| error.to_string()),
        Ok(()),
        "{person:?} {operator:?} {reason:?}"
    );
}

const FIRST_DAY: u64 = 10;
const NAMES: [&str; 3] = ["ada", "ben", "cleo"];

#[derive(Debug, Clone, Copy)]
struct Member {
    keeper: bool,
    active: bool,
    from: Option<u64>,
    until: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rules {
    suspended_count: bool,
    clerks_keep: bool,
    free: Option<usize>,
}

impl Rules {
    fn declared(self, version: &str) -> Value {
        let named = |first: &'static str, second: &'static str, both: bool| {
            if both {
                vec![first, second]
            } else {
                vec![first]
            }
        };
        let free: Vec<String> = self
            .free
            .map(|free| format!("user:{}", NAMES[free]))
            .into_iter()
            .collect();
        declaration(
            version,
            &named("active", "suspended", self.suspended_count),
            &named("keeper", "clerk", self.clerks_keep),
            &free.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    }

    fn in_force(self, member: Member, today: u64) -> bool {
        (member.active || self.suspended_count) && member.covers(today)
    }

    fn admits(self, members: &[Member; 3], who: usize, today: u64) -> bool {
        self.free == Some(who) || self.in_force(members[who], today)
    }

    fn keeps(self, member: Member, today: u64) -> bool {
        (member.keeper || self.clerks_keep)
            && member.until.is_none()
            && self.in_force(member, today)
    }

    fn change(
        self,
        next: Self,
        by: usize,
        members: &[Member; 3],
        today: u64,
    ) -> Result<(), (u16, Value)> {
        let refused = |status: u16, code: &str| Err((status, json!(code)));
        if !self.admits(members, by, today) {
            refused(403, "authz.no_active_access")
        } else if self == next {
            Ok(())
        } else if !self.keeps(members[by], today) {
            refused(403, "membership.keeper_required")
        } else if !next.admits(members, by, today) {
            refused(409, "membership.installer_without_access")
        } else if !members.iter().any(|member| next.keeps(*member, today)) {
            refused(409, "membership.last_keeper")
        } else {
            Ok(())
        }
    }
}

impl Member {
    fn covers(self, today: u64) -> bool {
        self.from.is_none_or(|first| first <= today) && self.until.is_none_or(|last| today <= last)
    }

    fn values(self) -> Result<Value, Failure> {
        let day = |day: Option<u64>| {
            let first = DEFAULT_LOCAL_CLOCK_MS.saturating_sub(DAY_MS.saturating_mul(FIRST_DAY));
            day.map(|day| day_in(first.saturating_add(DAY_MS.saturating_mul(day)), ZONE))
                .transpose()
        };
        Ok(json!({
            "role": if self.keeper { "keeper" } else { "clerk" },
            "status": if self.active { "active" } else { "suspended" },
            "starts": day(self.from)?, "ends": day(self.until)?
        }))
    }
}

#[derive(Debug, Clone, Copy)]
enum Step {
    NextDay,
    Relabel { by: usize },
    Change { by: usize, of: usize, to: Member },
    Declare { by: usize, next: Rules },
}

fn posted(
    runtime: &CellRuntime<NativeEngine>,
    by: &LocalActor,
    path: &str,
    body: &Value,
) -> Result<(u16, Value), Failure> {
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: path.to_owned(),
        query: "orgId=org_demo&environmentId=dev".to_owned(),
        headers: BTreeMap::new(),
        body: body.to_string(),
    };
    let answer = runtime.dispatch(&request, Some(by));
    Ok((answer.status, serde_json::from_str(&answer.body)?))
}

fn acted(
    runtime: &CellRuntime<NativeEngine>,
    by: usize,
    action: &str,
    body: &Value,
) -> Result<(u16, Value), Failure> {
    let path = format!("/v2/actions/sample.{action}");
    let (status, told) = posted(runtime, &person(NAMES[by]), &path, body)?;
    let code = told
        .pointer("/refusal/code")
        .unwrap_or_else(|| &told["code"]);
    Ok((status, code.clone()))
}

fn declared(
    runtime: &CellRuntime<NativeEngine>,
    by: usize,
    artifact: &Value,
) -> Result<Result<BTreeSet<&'static str>, (u16, Value)>, Failure> {
    let mut body = json!({"artifacts": [artifact]});
    let caller = person(NAMES[by]);
    let (status, plan) = posted(runtime, &caller, "/v1/cell/definitions:plan", &body)?;
    let unaudited = LocalActor::new(caller.user_id.clone(), roles()[..3].to_vec());
    let (same, untold) = posted(runtime, &unaudited, "/v1/cell/definitions:plan", &body)?;
    let names_nobody = untold["diagnostics"]
        .as_array()
        .is_none_or(|told| told.iter().all(|told| told["code"] != "defs.access_ends"));
    assert_eq!((same, &untold["code"]), (status, &plan["code"]));
    assert!(names_nobody, "{untold}");
    let named = plan["diagnostics"].as_array().into_iter().flatten();
    let ending: Vec<&str> = named
        .filter(|found| found["code"] == json!("defs.access_ends"))
        .filter_map(|found| found["message"].as_str())
        .collect();
    let losing = NAMES
        .into_iter()
        .filter(|name| {
            ending
                .iter()
                .any(|text| text.contains(&format!("user:{name}")))
        })
        .collect();
    let version = match status {
        200 => plan["baseVersion"].clone(),
        _ => json!(
            runtime
                .installed_app_definitions_version()
                .map_err(|refusal| refusal.message)?
                .unwrap_or(1)
        ),
    };
    body["expectedVersion"] = version;
    let (applied, told) = posted(runtime, &caller, "/v1/cell/definitions:apply", &body)?;
    assert_eq!((status, &plan["code"]), (applied, &told["code"]));
    Ok(match status {
        200 => Ok(losing),
        _ => Err((status, plan["code"].clone())),
    })
}

fn check_steps(steps: &[Step]) -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    let stored = directory.path().join("sample.sqlite");
    let mut documents: Vec<Value> = serde_json::from_str(include_str!("fixtures/members.json"))?;
    let mut rules = Rules {
        suspended_count: false,
        clerks_keep: false,
        free: None,
    };
    rules_of(&mut documents)?.push(audit_rule());
    documents.push(rules.declared("1.0.0"));
    let mut rows = vec![put_row(
        "sample.Card",
        "c1",
        [("label", "label-start".into())],
    )];
    let mut members = [true, false, false].map(|keeper| Member {
        keeper,
        active: true,
        from: None,
        until: None,
    });
    for (name, member) in NAMES.iter().zip(members) {
        rows.push(put_row(
            MEMBER,
            name,
            [
                ("person", format!("user:{name}").as_str().into()),
                (
                    "role",
                    if member.keeper { "keeper" } else { "clerk" }.into(),
                ),
                ("status", "active".into()),
            ],
        ));
    }
    let time = DEFAULT_LOCAL_CLOCK_MS.saturating_add(10);
    filled(&stored, &documents, &writes(demo_scope().key(), time, rows))?;
    let runtime = opened(&stored, &[])?;
    let reads = LiveReads::default();
    let mut today = FIRST_DAY;
    let mut known = BTreeSet::new();
    let mut screens = NAMES.map(|_name| None::<LiveSession>);
    let mut idle = NAMES.map(|_name| None::<LiveSession>);
    for (at, step) in std::iter::once(None)
        .chain(steps.iter().map(Some))
        .enumerate()
    {
        let mut label = None;
        let key = format!("step-{at}");
        let closed = (403, json!("authz.no_active_access"));
        match step.copied() {
            None => {}
            Some(Step::NextDay) => {
                today = today.saturating_add(1);
                let days = DAY_MS.saturating_mul(today.saturating_sub(FIRST_DAY));
                let _now = runtime.advance_clock_to(DEFAULT_LOCAL_CLOCK_MS.saturating_add(days));
            }
            Some(Step::Relabel { by }) => {
                let text = format!("label-{at}");
                let body = json!({
                    "ids": {"card": "c1"}, "input": {"label": text}, "idempotencyKey": key
                });
                let open = rules.admits(&members, by, today);
                let wanted = if open { (200, Value::Null) } else { closed };
                assert_eq!(acted(&runtime, by, "relabel", &body)?, wanted, "{at}");
                label = open.then_some(text);
                known.extend(open.then_some(by));
            }
            Some(Step::Change { by, of, to }) => {
                let body = json!({
                    "ids": {"member": NAMES[of]}, "input": to.values()?, "idempotencyKey": key
                });
                let mut next = members;
                next[of] = to;
                let wanted = if !rules.admits(&members, by, today) {
                    closed
                } else if next.iter().any(|member| rules.keeps(*member, today)) {
                    members = next;
                    known.insert(by);
                    (200, Value::Null)
                } else {
                    (409, json!("membership.last_keeper"))
                };
                assert_eq!(acted(&runtime, by, "change_member", &body)?, wanted, "{at}");
            }
            Some(Step::Declare { by, next }) => {
                let wanted = rules.change(next, by, &members, today).map(|()| {
                    let ends = |who: &usize| {
                        rules.admits(&members, *who, today) && !next.admits(&members, *who, today)
                    };
                    known
                        .iter()
                        .copied()
                        .filter(ends)
                        .map(|who| NAMES[who])
                        .collect()
                });
                let told = declared(&runtime, by, &next.declared(&format!("1.0.{at}")))?;
                assert_eq!(told, wanted, "{at}");
                if told.is_ok() {
                    rules = next;
                }
            }
        }
        reads.committed(&runtime, None);
        for (((who, name), screen), idle) in
            NAMES.iter().enumerate().zip(&mut screens).zip(&mut idle)
        {
            let (actor, open) = (person(name), rules.admits(&members, who, today));
            let who = format!("{name} at step {at}");
            let admission = runtime.admission(Some(&actor.clone().attested()));
            assert_eq!(admission.is_ok(), open, "{who}");
            let quiet = idle
                .as_mut()
                .map_or_else(Vec::new, |session| session.refresh_likely(&reads, &runtime));
            let ended = matches!(quiet.last(), Some(Outgoing::Close { code: 4401, .. }));
            assert_eq!(ended, idle.is_some() && !open, "{who}: {quiet:?}");
            let newcomer = followed(&runtime, &actor);
            let told = newcomer.as_ref().err().map(String::as_str);
            let refused = (!open).then_some("authz.no_active_access");
            assert_eq!(told, refused, "{who}");
            *idle = newcomer.ok().map(|fresh| idle.take().unwrap_or(fresh));
            let mut out = Vec::new();
            let session = if let Some(mut session) = screen.take() {
                out.extend(session.refresh(&reads, &runtime));
                if !matches!(out.last(), Some(Outgoing::Close { .. })) {
                    out.extend(session.pulse(&reads, &runtime));
                }
                session
            } else {
                let Ok(mut session) = followed(&runtime, &actor) else {
                    continue;
                };
                let path = "/v1/objects/sample.Card?orgId=org_demo&environmentId=dev";
                let message = json!({"type": "subscribe", "id": "cards", "path": path});
                out.extend(session.receive(&reads, &runtime, &message.to_string()));
                session
            };
            let ended = matches!(out.last(), Some(Outgoing::Close { code: 4401, .. }));
            assert_eq!(ended, !open, "{who}: {out:?}");
            let shown = |text: &str| {
                out.iter().any(
                    |sent| matches!(sent, Outgoing::Message(message) if message.contains(text)),
                )
            };
            if open {
                assert!(label.as_deref().is_none_or(shown), "{who}: {out:?}");
                *screen = Some(session);
            } else {
                assert!(!shown("label-"), "{who}: {out:?}");
            }
        }
    }
    Ok(())
}

#[hegel::test(crate::hegel_cases(80))]
fn access_follows_the_records_while_people_are_connected(tc: hegel::TestCase) {
    let count = tc.draw(crate::ints(1_usize, 12));
    let mut steps = Vec::with_capacity(count);
    for _ in 0..count {
        let who = || crate::ints(0_usize, NAMES.len().saturating_sub(1));
        steps.push(match tc.draw(crate::ints(0_u8, 7)) {
            0 => Step::NextDay,
            1 => Step::Relabel { by: tc.draw(who()) },
            2 | 3 => Step::Declare {
                by: tc.draw(who()),
                next: Rules {
                    suspended_count: tc.draw(gs::booleans()),
                    clerks_keep: tc.draw(gs::booleans()),
                    free: tc.draw(gs::booleans()).then(|| tc.draw(who())),
                },
            },
            _ => {
                let day = || {
                    let at = tc.draw(crate::ints(
                        FIRST_DAY.saturating_sub(2),
                        FIRST_DAY.saturating_add(4),
                    ));
                    tc.draw(gs::booleans()).then_some(at)
                };
                let (from, until) = (day(), day());
                Step::Change {
                    by: tc.draw(who()),
                    of: tc.draw(who()),
                    to: Member {
                        keeper: tc.draw(gs::booleans()),
                        active: tc.draw(gs::booleans()),
                        from,
                        until,
                    },
                }
            }
        });
    }
    assert_eq!(
        check_steps(&steps).map_err(|error| error.to_string()),
        Ok(()),
        "{steps:?}"
    );
}
