use std::collections::BTreeMap;

use norn_cell::engine::SqlEngine;

use super::{CellRuntime, HttpRequest, HttpResponse};
use crate::object_routes::activity::{ActivityParams, get_activity};
use crate::policy::{LocalActor, PolicyObjectAccess, with_actor};
use crate::refusal::Refusal;
use crate::scope::ScopeQuery;

const KNOWN: [&str; 10] = [
    "orgId",
    "environmentId",
    "objectType",
    "id",
    "actor",
    "actionId",
    "from",
    "to",
    "limit",
    "cursor",
];

impl<E: SqlEngine> CellRuntime<E> {
    pub(super) fn dispatch_activity(
        &self,
        req: &HttpRequest,
        scope: &ScopeQuery,
        params: &BTreeMap<String, String>,
        actor: Option<&LocalActor>,
    ) -> HttpResponse {
        if req.method != "GET" {
            return HttpResponse::method_not_allowed("GET");
        }
        let given = req
            .query
            .split('&')
            .filter(|field| !field.is_empty())
            .count();
        if given != params.len() || params.keys().any(|name| !KNOWN.contains(&name.as_str())) {
            return HttpResponse::refusal(&Refusal::invalid(
                "activity accepts each of its documented parameters once",
            ));
        }
        let take = |name: &str| params.get(name).cloned();
        let asked = ActivityParams {
            object_type: take("objectType"),
            id: take("id"),
            actor: take("actor"),
            action_id: take("actionId"),
            from: take("from"),
            to: take("to"),
            limit: take("limit"),
            cursor: take("cursor"),
        };
        let result = self
            .definitions_epoch
            .read()
            .map_err(Refusal::host)
            .and_then(|_epoch| {
                with_actor(actor, || {
                    get_activity(
                        &self.host,
                        scope,
                        actor.map(|caller| caller.user_id.as_str()),
                        &asked,
                        &PolicyObjectAccess,
                    )
                })
            });
        match result {
            Ok(page) => HttpResponse::disclosed(&page),
            Err(refusal) => HttpResponse::refusal(&refusal),
        }
    }
}

#[cfg(all(test, feature = "native", not(target_arch = "wasm32")))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::sync::Mutex;

    use norn_cell::engine::{NativeEngine, SqlEngine as _};
    use norn_cell::{ObjectRecord, StoreOptions};
    use norn_ir::RuntimeValue;
    use norn_kernel::{
        CellCommit, CellHost as _, FactKey, FactMutation, FactVersion, FactWrite, LogicalTime,
    };
    use serde_json::{Value, json, value::RawValue};

    use super::{ActivityParams, CellRuntime};
    use crate::authz::{ReadCapability, read_denied};
    use crate::object_routes::ObjectAccess;
    use crate::object_routes::activity::activity_within;
    use crate::policy::{LocalActor, PolicyObjectAccess, with_actor};
    use crate::refusal::Refusal;
    use crate::runtime::{DEFAULT_LOCAL_CLOCK_MS, LocalCellPacks};
    use crate::scope::{CellScope, ScopeQuery};

    const CARD: &str = "sample.Card";
    const READER: &str = "clerk@demo";
    const DAY_MS: u64 = 86_400_000;
    const WINDOW: u64 = 256;
    const WHOLE: usize = 100;
    const PUSHED: usize = 4;
    const LONG: usize = 320;

    type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
    type Written = (u64, usize, u64, bool);
    type Answered = (Option<BTreeSet<String>>, BTreeSet<(String, u64)>);

    struct Case {
        writes: Vec<Written>,
        unseen: BTreeSet<String>,
        released: Option<usize>,
        limit: usize,
    }

    struct Asked {
        unseen: BTreeSet<String>,
        walked: Mutex<BTreeSet<(String, u64)>>,
        opened: Mutex<BTreeMap<String, u64>>,
    }

    impl ObjectAccess for Asked {
        fn access(
            &self,
            scope: &CellScope,
            actor: &str,
            capability: ReadCapability,
            object_type: &str,
            row: Option<&ObjectRecord>,
        ) -> Result<norn_kernel::authz::AccessRequest, Refusal> {
            if let Some(row) = row {
                let mut walked = self.walked.lock().map_err(Refusal::host)?;
                walked.insert((row.id.clone(), row.version));
            }
            if let Some(row) = row
                && self.unseen.contains(&row.id)
            {
                let mut opened = self.opened.lock().map_err(Refusal::host)?;
                let times = opened.entry(row.id.clone()).or_default();
                *times = times.saturating_add(1);
                return Err(read_denied());
            }
            PolicyObjectAccess.access(scope, actor, capability, object_type, row)
        }
    }

    fn said<T>(outcome: Result<T, Refusal>) -> Test<T> {
        outcome.map_err(|refusal| format!("{}: {}", refusal.code, refusal.explanation).into())
    }

    fn opened(stored: &Path, documents: &[Value]) -> Test<CellRuntime<NativeEngine>> {
        let app_artifacts: Vec<Box<RawValue>> =
            serde_json::from_str(&serde_json::to_string(documents)?)?;
        let packs = LocalCellPacks {
            app_artifacts: &app_artifacts,
            ..LocalCellPacks::default()
        };
        let scope = CellScope {
            org_id: "org_demo".into(),
            environment_id: "dev".into(),
        };
        said(CellRuntime::open_file(
            stored,
            scope,
            DEFAULT_LOCAL_CLOCK_MS,
            &packs,
        ))
    }

    fn documents(marked: bool) -> Test<Vec<Value>> {
        let mut documents: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/fixtures/later_markings.json"))?;
        let card = documents
            .iter_mut()
            .find(|document| document.get("artifactId") == Some(&"sample.Card.entity".into()))
            .ok_or("no card")?;
        card.pointer_mut("/payload/objectType/properties")
            .and_then(Value::as_array_mut)
            .ok_or("no fields")?
            .push(json!({"id": "note", "type": {"kind": "text"}}));
        card.pointer_mut("/payload/extensions/norn.v2~11.0.0/object/properties")
            .and_then(Value::as_object_mut)
            .ok_or("no form")?
            .insert(
                "note".to_owned(),
                json!({"type": {"kind": "text", "maxBytes": 32}}),
            );
        for field in [
            "/payload/objectType/properties/0",
            "/payload/objectType/properties/2",
            "/payload/extensions/norn.v2~11.0.0/object/properties/cost",
            "/payload/extensions/norn.v2~11.0.0/object/properties/note",
        ] {
            let field = card.pointer_mut(field).and_then(Value::as_object_mut);
            let field = field.ok_or("no field")?;
            if marked {
                field.insert("markings".to_owned(), json!(["sample.first"]));
            } else {
                field.remove("markings");
            }
        }
        Ok(documents)
    }

    fn release(stored: &Path, id: &str, version: u64) -> Test {
        let engine = NativeEngine::open(stored, StoreOptions::default())?;
        let version = i64::try_from(version)?;
        for lifted in include_str!("../../tests/fixtures/release_marking.sql").split(';') {
            let held = r#"["sample.first"]"#;
            engine.execute(
                lifted,
                &[
                    CARD.into(),
                    id.into(),
                    version.into(),
                    held.into(),
                    "note".into(),
                ],
            )?;
        }
        Ok(())
    }

    fn written(
        stored: &Path,
        case: &Case,
    ) -> Test<(CellRuntime<NativeEngine>, BTreeMap<String, u64>)> {
        let runtime = opened(stored, &documents(false)?)?;
        let mut versions = BTreeMap::<String, u64>::new();
        let mut time = DEFAULT_LOCAL_CLOCK_MS;
        let mut cell = said(runtime.host.cell())?;
        let mut labels = BTreeMap::<String, u64>::new();
        for (days, record, times, hidden) in &case.writes {
            time = time.saturating_add(days.saturating_mul(DAY_MS));
            for _ in 0..*times {
                time = time.saturating_add(1);
                let id = format!("c{record}");
                let version = versions.entry(id.clone()).or_default();
                let label = labels.entry(id.clone()).or_default();
                if !hidden {
                    *label = label.saturating_add(1);
                }
                let values = BTreeMap::from([
                    (
                        "label".to_owned(),
                        RuntimeValue::from(format!("label {label}").as_str()),
                    ),
                    ("note".to_owned(), RuntimeValue::from("kept")),
                    (
                        "cost".to_owned(),
                        RuntimeValue::from(i64::try_from(*version)?),
                    ),
                ]);
                cell.advance_to(LogicalTime::from_millis(time));
                let commit = cell.commit(CellCommit {
                    writes: vec![FactWrite {
                        key: FactKey::new(CARD, id.as_str()),
                        expected: FactVersion(*version),
                        mutation: FactMutation::Put { values },
                    }],
                    ..CellCommit::empty()
                });
                drop(commit.map_err(|error| format!("{error:?}"))?);
                *version = version.saturating_add(1);
            }
        }
        drop(cell);
        drop(runtime);
        let marked = documents(true)?;
        drop(opened(stored, &marked)?);
        if let Some(record) = case.released {
            let id = format!("c{record}");
            release(stored, &id, *versions.get(&id).ok_or("never saved")?)?;
        }
        Ok((opened(stored, &marked)?, versions))
    }

    fn page(runtime: &CellRuntime<NativeEngine>, case: &Case, allowed: u64) -> Test<Answered> {
        let scope = ScopeQuery {
            org_id: Some("org_demo".into()),
            environment_id: Some("dev".into()),
        };
        let params = ActivityParams {
            limit: Some(case.limit.to_string()),
            ..ActivityParams::default()
        };
        let reader = LocalActor::new(READER, vec!["clerk".into(), "member".into()]);
        let asked = Asked {
            unseen: case.unseen.clone(),
            walked: Mutex::default(),
            opened: Mutex::default(),
        };
        let page = with_actor(Some(&reader), || {
            let (host, reader) = (&runtime.host, Some(READER));
            activity_within(host, &scope, reader, &params, &asked, allowed)
        });
        let seen = match page {
            Ok(page) => {
                let page = serde_json::to_value(&page)?;
                let entries = page.get("entries").and_then(|entries| entries.as_array());
                let ids = entries.ok_or("no entries")?.iter();
                Some(
                    ids.filter_map(|entry| Some(entry.get("id")?.as_str()?.to_owned()))
                        .collect(),
                )
            }
            Err(refusal) => {
                assert_eq!(refusal.code, "activity.range_too_wide");
                None
            }
        };
        let opened = asked.opened.into_inner();
        let opened = opened.map_err(|error| error.to_string())?;
        assert!(opened.values().all(|times| *times == 1), "{opened:?}");
        let walked = asked.walked.into_inner();
        Ok((seen, walked.map_err(|error| error.to_string())?))
    }

    fn charged_for_each_walked_version(case: &Case) -> Test {
        let directory = tempfile::tempdir()?;
        let (runtime, versions) = written(&directory.path().join("cards.sqlite"), case)?;
        let readable = || versions.iter().filter(|(id, _)| !case.unseen.contains(*id));
        if case.limit == WHOLE {
            let work: u64 = readable()
                .map(|(_, version)| version.saturating_add(*version.min(&WINDOW)))
                .sum();
            let (seen, _) = page(&runtime, case, work)?;
            assert_eq!(seen, Some(readable().map(|(id, _)| id.clone()).collect()));
            if let Some(less) = work.checked_sub(1) {
                assert_eq!(page(&runtime, case, less)?.0, None, "{work}");
            }
            return Ok(());
        }
        let (seen, walked) = page(&runtime, case, u64::MAX)?;
        assert!(seen.is_some());
        let pushed = format!("c{PUSHED}");
        let long = walked.iter().filter(|(id, _)| *id == pushed).count();
        assert!(long > LONG, "{long}");
        let walked = walked.iter().filter(|(id, _)| !case.unseen.contains(id));
        let less = u64::try_from(walked.count())?.saturating_sub(1);
        assert_eq!(page(&runtime, case, less)?.0, None, "{less}");
        Ok(())
    }

    #[hegel::test(crate::hegel_cases(48))]
    fn a_feed_is_charged_for_every_version_it_walks_and_opens_a_record_once(tc: hegel::TestCase) {
        let pushed = tc.draw(hegel::generators::booleans());
        let mut writes: Vec<Written> = (0..tc.draw(crate::ints(1_usize, 12)))
            .map(|_| {
                let long = !pushed && tc.draw(crate::ints(0_u8, 19)) == 0;
                let times = if long {
                    tc.draw(crate::ints(250_u64, 300))
                } else {
                    tc.draw(crate::ints(1_u64, 3))
                };
                (
                    tc.draw(crate::ints(0_u64, 2)),
                    tc.draw(crate::ints(0_usize, PUSHED)),
                    times,
                    tc.draw(hegel::generators::booleans()),
                )
            })
            .collect();
        let mut limit = WHOLE;
        if pushed {
            limit = tc.draw(crate::ints(1_usize, PUSHED.saturating_sub(1)));
            let first = (0..=PUSHED).map(|record| (0, record, 1, false));
            drop(writes.splice(0..0, first));
            let times = u64::try_from(LONG.saturating_add(tc.draw(crate::ints(0_usize, 40))));
            let times = times.unwrap_or_default();
            writes.push((1, PUSHED, 1, false));
            writes.extend((0..=limit).map(|record| (0, record, 1, true)));
            writes.push((0, PUSHED, times, false));
        }
        let last = if pushed {
            PUSHED.saturating_sub(1)
        } else {
            PUSHED
        };
        let case = Case {
            released: pushed.then_some(PUSHED),
            unseen: (0..tc.draw(crate::ints(0_usize, 2)))
                .map(|_| format!("c{}", tc.draw(crate::ints(0_usize, last))))
                .collect(),
            writes,
            limit,
        };
        assert_eq!(
            charged_for_each_walked_version(&case).map_err(|error| error.to_string()),
            Ok(()),
            "{:?} {:?} {}",
            case.writes,
            case.unseen,
            case.limit
        );
    }
}
