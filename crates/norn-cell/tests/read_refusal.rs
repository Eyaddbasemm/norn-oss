use norn_cell::CellError;
use norn_cell::engine::{
    CallbackEngine, CallbackStorageEmulator, NativeEngine, SqlEngine, SqlValue, WriteRevision,
};
use norn_cell::fork::ForkEngine as _;
use norn_cell::store::StoreOptions;

fn assert_write_refused<T: std::fmt::Debug>(outcome: Result<T, CellError>, context: &str) {
    assert!(
        matches!(&outcome, Err(CellError::Engine(why)) if why == "a read may not save"),
        "{context}: expected write refusal, got {outcome:?}"
    );
}

#[test]
fn pragma_optimize_tvf_is_refused_across_engines_without_mutating_schema_or_revision()
-> Result<(), CellError> {
    let blocked = [
        "SELECT * FROM pragma_optimize(0x10002)",
        "SELECT * FROM PRAGMA_OPTIMIZE(0x10002)",
        "SELECT * FROM main.pragma_optimize(0x10002)",
        "SELECT * FROM \"pragma_optimize\"(0x10002)",
        "SELECT * FROM `pragma_optimize`(0x10002)",
        "SELECT * FROM [pragma_optimize](0x10002)",
        "SELECT * FROM 'pragma_optimize'(0x10002)",
        "SELECT * FROM 'pragma_optimize'",
        "WITH x AS (SELECT * FROM pragma_optimize(0x10002)) SELECT * FROM x",
        "VALUES ((SELECT count(*) FROM pragma_optimize(0x10002)))",
        "SELECT * FROM pragma_wal_checkpoint",
        "SELECT * FROM pragma_incremental_vacuum",
        "SELECT * FROM pragma_journal_mode",
        "SELECT * FROM pragma_page_size",
        "SELECT * FROM sneaky_optimize_view",
    ];
    norn_testkit::finite::check_oracle(blocked, |sql| -> Result<(), CellError> {
        let setup = "CREATE TABLE item (id INTEGER PRIMARY KEY); \
                     INSERT INTO item VALUES (1); \
                     CREATE VIEW sneaky_optimize_view AS SELECT * FROM pragma_optimize(0x10002)";
        let native = NativeEngine::open_in_memory()?;
        native.execute_batch(setup)?;
        native.refuse_writes(true);
        assert_write_refused(native.query(sql, &[]), sql);
        assert_write_refused(native.execute(sql, &[]), sql);
        let native_stat = native.query(
            "SELECT name FROM sqlite_schema WHERE name = 'sqlite_stat1'",
            &[],
        )?;
        assert!(
            native_stat.is_empty(),
            "{sql}: native sqlite_stat1 must not be created"
        );

        if sql != "SELECT * FROM sneaky_optimize_view" {
            let revision = WriteRevision::new();
            revision.refuse(true);
            let before_rev = revision.current(false);
            assert_write_refused(revision.note(sql), sql);
            assert_eq!(revision.current(false), before_rev, "{sql}");

            let cb_native = NativeEngine::open_in_memory()?;
            cb_native.execute_batch(setup)?;
            let cb = CallbackEngine::new(CallbackStorageEmulator::new(cb_native));
            let cb_before = cb.read_cache_revision()?;
            cb.refuse_writes(true);
            assert_write_refused(cb.query(sql, &[]), sql);
            assert_write_refused(cb.execute(sql, &[]), sql);
            assert_eq!(cb.read_cache_revision()?, cb_before, "{sql}");
            let cb_stat = cb.query(
                "SELECT name FROM sqlite_schema WHERE name = 'sqlite_stat1'",
                &[],
            )?;
            assert!(
                cb_stat.is_empty(),
                "{sql}: callback sqlite_stat1 must not be created"
            );
        }
        Ok(())
    })?;

    let cb_native = NativeEngine::open_in_memory()?;
    cb_native
        .execute_batch("CREATE TABLE item (id INTEGER PRIMARY KEY); INSERT INTO item VALUES (1)")?;
    let cb = CallbackEngine::new(CallbackStorageEmulator::new(cb_native));
    let before = cb.read_cache_revision()?;
    let _rows = cb.query("SELECT * FROM pragma_optimize(0x10002)", &[])?;
    let after = cb.read_cache_revision()?;
    assert_ne!(before, after, "pragma_optimize must advance WriteRevision");
    Ok(())
}

#[test]
fn cached_drop_trigger_if_exists_is_refused_and_trigger_survives() -> Result<(), CellError> {
    norn_testkit::finite::check_oracle([false, true], |cross_connection| -> Result<(), CellError> {
        let dir = tempfile::tempdir().map_err(|e| CellError::Engine(e.to_string()))?;
        let path = dir.path().join("cell.sqlite");
        let engine = NativeEngine::open(&path, StoreOptions::default())?;
        let peer = cross_connection
            .then(|| NativeEngine::open(&path, StoreOptions::default()))
            .transpose()?;
        engine.execute_batch("CREATE TABLE item (id INTEGER PRIMARY KEY)")?;
        if let Some(peer) = peer {
            engine.refuse_writes(true);
            let _noop = engine.query("DROP TRIGGER IF EXISTS trg", &[])?;
            peer.execute_batch("CREATE TRIGGER trg AFTER INSERT ON item BEGIN SELECT 1; END")?;
            peer.close()?;
        } else {
            let _noop = engine.query("DROP TRIGGER IF EXISTS trg", &[])?;
            engine.execute_batch("CREATE TRIGGER trg AFTER INSERT ON item BEGIN SELECT 1; END")?;
            engine.refuse_writes(true);
        }
        assert_write_refused(
            engine.query("DROP TRIGGER IF EXISTS trg", &[]),
            "query cached DROP TRIGGER IF EXISTS",
        );
        assert_write_refused(
            engine.execute("DROP TRIGGER IF EXISTS trg", &[]),
            "execute cached DROP TRIGGER IF EXISTS",
        );
        let triggers = engine.query(
            "SELECT name FROM sqlite_schema WHERE type = 'trigger' AND name = 'trg'",
            &[],
        )?;
        assert_eq!(
            triggers,
            vec![vec![SqlValue::Text("trg".to_owned())]],
            "trigger must survive (cross_connection={cross_connection})"
        );
        Ok(())
    })
}

#[test]
fn mutating_pragmas_attach_and_maintenance_are_refused_while_reads_succeed() -> Result<(), CellError>
{
    norn_testkit::finite::check_oracle([false, true], |prewarm_cache| -> Result<(), CellError> {
        let dir = tempfile::tempdir().map_err(|e| CellError::Engine(e.to_string()))?;
        let path = dir.path().join("cell.sqlite");
        let engine = NativeEngine::open(&path, StoreOptions::default())?;
        engine.execute_batch(
            "CREATE TABLE item (id INTEGER PRIMARY KEY); INSERT INTO item VALUES (1)",
        )?;
        if prewarm_cache {
            engine.execute("ATTACH DATABASE ':memory:' AS aux", &[])?;
            engine.execute("DETACH DATABASE aux", &[])?;
        }
        engine.refuse_writes(true);
        let refused_statements = [
            "PRAGMA foreign_keys = OFF",
            "PRAGMA synchronous = OFF",
            "PRAGMA writable_schema = ON",
            "PRAGMA optimize(0x10002)",
            "PRAGMA optimize",
            "ATTACH DATABASE ':memory:' AS aux",
            "VACUUM",
            "ANALYZE",
            "SAVEPOINT sp",
        ];
        for sql in refused_statements {
            assert_write_refused(engine.query(sql, &[]), sql);
            assert_write_refused(engine.execute(sql, &[]), sql);
        }
        assert_write_refused(engine.checkpoint_wal(), "checkpoint_wal");
        assert_write_refused(engine.checkpoint_wal_passive(), "checkpoint_wal_passive");
        assert_write_refused(engine.checkpoint_wal_truncate(), "checkpoint_wal_truncate");
        assert_write_refused(engine.cap_bytes(65_536), "cap_bytes");
        assert_write_refused(engine.admitted(), "admitted");
        assert_write_refused(engine.definition_writes(|| Ok(())), "definition_writes");

        let fk = engine.query("PRAGMA foreign_keys", &[])?;
        assert_eq!(fk, vec![vec![SqlValue::Integer(1)]]);
        let writable = engine.query("PRAGMA writable_schema", &[])?;
        assert_eq!(writable, vec![vec![SqlValue::Integer(0)]]);
        let dbs = engine.query("PRAGMA database_list", &[])?;
        assert!(
            dbs.iter()
                .all(|row| row.get(1) != Some(&SqlValue::Text("aux".to_owned()))),
            "aux database must not be attached: {dbs:?}"
        );
        let version = engine.query("PRAGMA data_version", &[])?;
        assert_eq!(version.len(), 1);
        let _pages = engine.query("PRAGMA page_count", &[])?;
        let _size = engine.query("PRAGMA page_size", &[])?;
        let _freelist = engine.query("PRAGMA freelist_count", &[])?;
        let _bytes = engine.fork_bytes()?;
        let _ext = engine.external_data_version()?;
        let cols = engine.query("SELECT name FROM pragma_table_info('item', 'main')", &[])?;
        assert_eq!(cols, vec![vec![SqlValue::Text("id".to_owned())]]);
        let _xcols = engine.query("SELECT name FROM pragma_table_xinfo('item', 'main')", &[])?;
        let _tables = engine.query("SELECT name FROM pragma_table_list", &[])?;
        let _fks = engine.query(
            "SELECT id FROM pragma_foreign_key_list('item', 'main')",
            &[],
        )?;
        let rows = engine.query("SELECT id FROM item", &[])?;
        assert_eq!(rows, vec![vec![SqlValue::Integer(1)]]);

        engine.refuse_writes(false);
        engine.execute("INSERT INTO item VALUES (2)", &[])?;
        let after = engine.query("SELECT id FROM item ORDER BY id", &[])?;
        assert_eq!(
            after,
            vec![vec![SqlValue::Integer(1)], vec![SqlValue::Integer(2)]]
        );
        Ok(())
    })
}
