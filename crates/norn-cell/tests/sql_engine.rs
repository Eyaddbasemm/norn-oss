#![allow(
    clippy::expect_used,
    clippy::panic,
    missing_docs,
    reason = "integration-test crate"
)]
#![cfg(feature = "native")]

use crate::hegel_support::{TestCase, VecOf, cases, draw};
use norn_cell::engine::{
    MAX_PARAMETERS, MAX_SAFE_INTEGER, MAX_STATEMENT_BYTES, NativeEngine, SqlEngine, SqlValue,
};
use norn_cell::{CellError, StoreOptions};
use std::collections::BTreeSet;

fn contents(engine: &impl SqlEngine) -> Vec<Vec<SqlValue>> {
    engine
        .query("SELECT id FROM item ORDER BY id", &[])
        .expect("contents")
}

#[hegel::test(cases(16))]
fn sql_engine_transactions_identifiers_and_limits_hold(tc: TestCase) {
    let trace = draw(&tc, VecOf((0i64..16, 0u8..8), 1..32));
    let engine = NativeEngine::open_in_memory().expect("open");
    engine
        .execute_batch("CREATE TABLE item (id INTEGER PRIMARY KEY)")
        .expect("schema");
    let mut keys = BTreeSet::new();
    for (id, op) in trace {
        let ins = || engine.execute("INSERT INTO item VALUES (?1)", &[SqlValue::Integer(id)]);
        let existed = keys.contains(&id);
        if op == 7 && !existed {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    engine.transaction(|| -> Result<(), CellError> {
                        ins()?;
                        panic!("interrupted")
                    })
                }))
                .is_err()
            );
        } else {
            let res = engine.transaction(|| {
                if op == 6 {
                    return engine
                        .execute_batch(&format!("INSERT INTO item VALUES ({id}); COMMIT"));
                }
                ins()?;
                match op {
                    0 | 7 => Ok(()),
                    1 => engine.transaction(|| Ok::<_, CellError>(())),
                    2 => engine.execute("COMMIT", &[]),
                    3 => engine.execute("ROLLBACK", &[]),
                    4 => engine.execute("END", &[]),
                    _ => engine.execute("SAVEPOINT nested", &[]),
                }
            });
            assert_eq!(res.is_ok(), op == 0 && keys.insert(id));
        }
        assert_eq!(
            contents(&engine),
            keys.iter()
                .map(|i| vec![SqlValue::Integer(*i)])
                .collect::<Vec<_>>()
        );
    }
    assert!(
        engine
            .query("SELECT \"missing_col\" FROM item", &[])
            .is_err()
    );
    assert!(
        engine
            .execute(&" ".repeat(MAX_STATEMENT_BYTES.saturating_add(1)), &[])
            .is_err()
    );
    let too_many = vec![SqlValue::Null; MAX_PARAMETERS.saturating_add(1)];
    assert!(engine.execute("SELECT 1", &too_many).is_err());
    assert!(
        engine
            .execute(
                "SELECT ?1",
                &[SqlValue::Integer(MAX_SAFE_INTEGER.saturating_add(1))]
            )
            .is_err()
    );
}

#[hegel::test(cases(16))]
fn a_file_version_changes_exactly_when_another_connection_saves(tc: TestCase) {
    let steps = draw(&tc, VecOf(0u8..4, 1..32));
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("shared.sqlite");
    let open = || {
        let engine = NativeEngine::open(&path, StoreOptions::default()).expect("open");
        engine.admitted().expect("admitted");
        engine
    };
    let engine = open();
    engine
        .execute_batch("CREATE TABLE item (id INTEGER PRIMARY KEY)")
        .expect("schema");
    let other = open();
    let version = || engine.external_data_version().expect("version");
    let mut last = version();
    let mut saved = 0_usize;
    assert!(last.is_some());
    for step in steps {
        let save = |by: &NativeEngine| by.execute("INSERT INTO item DEFAULT VALUES", &[]);
        match step {
            0 => save(&engine).expect("own save"),
            1 => save(&other).expect("other save"),
            2 => engine
                .read_snapshot(|| {
                    assert_eq!(version(), last);
                    save(&other)?;
                    assert_eq!(version(), last);
                    assert_eq!(contents(&engine).len(), saved);
                    Ok(())
                })
                .expect("read"),
            _ => {}
        }
        saved = saved.saturating_add(usize::from(step != 3));
        let now = version();
        assert_eq!(now != last, step == 1 || step == 2, "{step}");
        assert_eq!(version(), now);
        assert_eq!(contents(&engine).len(), saved);
        last = now;
    }
}
