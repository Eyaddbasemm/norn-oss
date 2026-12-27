use norn_ir::RuntimeValue as Value;
use norn_kernel::world::outbox::Queue;
use norn_kernel::world::outbox_ledger::{
    ApplyStatus, DispatchProof, OutboxDigest, OutboxLedgerRefusal, ReconciliationDecision,
};

use crate::codec::canonical_json;
use crate::engine::{MAX_SAFE_INTEGER, SqlEngine, SqlValue, params};
use crate::error::CellError;
use crate::export::ExportRecord;
use crate::outbox_ledger;
use crate::read::{HostReader, to_i64, to_u64};
use crate::store::{At, CommitOutcome, EffectRow, HostStore, MAIN_WORLD, SystemWrite};
use crate::system::{META, OUTBOX, PERFORM_CLAIM, RUN};
use crate::write::Writer;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestoreFence {
    Unfenced,
    FencedAt { generation: u64 },
}

impl RestoreFence {
    pub(crate) const fn from_optional(g: Option<u64>) -> Self {
        match g {
            Some(generation) => Self::FencedAt { generation },
            None => Self::Unfenced,
        }
    }
    pub(crate) const fn generation(self) -> Option<u64> {
        match self {
            Self::Unfenced => None,
            Self::FencedAt { generation } => Some(generation),
        }
    }
    pub(crate) const fn or(self, fallback: Self) -> Self {
        match self {
            Self::FencedAt { .. } => self,
            Self::Unfenced => fallback,
        }
    }
    pub(crate) const fn blocks(self, generation: u64) -> bool {
        matches!(self, Self::FencedAt { generation: f } if generation <= f)
    }
    pub(crate) fn load<E: SqlEngine>(conn: &E, command_id: &str) -> Result<Self, CellError> {
        let value = conn.query_optional(
            &format!("SELECT \"value\" FROM \"{META}\" WHERE \"key\"=?1"),
            params![format!("restore:perform_fence:{command_id}")],
            |r| r.get_ref(0).cloned(),
        )?;
        match value {
            None => Ok(Self::Unfenced),
            Some(SqlValue::Text(raw)) => {
                let valid = !raw.is_empty()
                    && raw.bytes().all(|b| b.is_ascii_digit())
                    && (raw.len() == 1 || !raw.starts_with('0'));
                let generation = valid
                    .then(|| raw.parse::<u64>().ok())
                    .flatten()
                    .filter(|&g| g <= u64::try_from(MAX_SAFE_INTEGER).unwrap_or(u64::MAX))
                    .ok_or_else(|| CellError::LedgerCorrupt {
                        seq: 0,
                        reason: format!("invalid restore fence generation: {raw:?}"),
                    })?;
                Ok(Self::FencedAt { generation })
            }
            Some(SqlValue::Null | SqlValue::Integer(_) | SqlValue::Real(_) | SqlValue::Blob(_)) => {
                Err(CellError::LedgerCorrupt {
                    seq: 0,
                    reason: "invalid restore fence generation: non-text metadata value".to_owned(),
                })
            }
        }
    }
}

impl EffectRow {
    pub(crate) fn expiry_timer_id(&self) -> Option<&str> {
        match self {
            Self::Schedule { timer } => Some(&timer.timer_id),
            Self::CancelTimer { timer_id } => Some(timer_id),
            Self::Enqueue { .. }
            | Self::ClaimPerform { .. }
            | Self::ReconcileOutbox { .. }
            | Self::RecordCompensation { .. }
            | Self::RecordLateOutcome { .. } => None,
        }
    }
}

fn check_outcome_matches(
    command_id: &str,
    generation: u64,
    outcome: &Value,
    ok: bool,
    digest: OutboxDigest,
) -> Result<(), CellError> {
    if outbox_ledger::outcome_digest(outcome)? != digest
        || outbox_ledger::outcome_is_ok(outcome) != ok
    {
        return Err(CellError::OutboxLedgerRefused {
            command_id: command_id.to_owned(),
            generation,
            refusal: OutboxLedgerRefusal::OutcomeDiverged,
        });
    }
    Ok(())
}

fn write_result_and_run<E: SqlEngine>(
    conn: &E,
    command_id: &str,
    generation: u64,
    outcome: &Value,
    only_if_empty: bool,
) -> Result<(), CellError> {
    let (encoded, gen_sql) = (canonical_json(outcome)?, to_i64(generation, "generation")?);
    conn.execute(
        &format!(
            "UPDATE \"{OUTBOX}\" SET \"result\"=?1 WHERE \"command_id\"=?2 AND \"generation\"=?3"
        ),
        params![encoded, command_id, gen_sql],
    )?;
    let attempts: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM \"{RUN}\" WHERE \"command_id\"=?1 AND \"generation\"=?2"),
        params![command_id, gen_sql],
        |r| r.get(0),
    )?;
    if only_if_empty && attempts != 0 {
        return Ok(());
    }
    let attempt = to_u64(attempts, "attempt")?
        .checked_add(1)
        .ok_or(CellError::OutOfRange("attempt"))?;
    conn.execute(
        &format!("INSERT INTO \"{RUN}\" (\"command_id\",\"generation\",\"attempt\",\"outcome\",\"consumed_commit_seq\") VALUES (?1,?2,?3,?4,NULL)"),
        params![command_id, gen_sql, to_i64(attempt, "attempt")?, encoded],
    )
}

pub(crate) fn restore_consumed_result<E: SqlEngine>(
    store: &mut HostStore<E>,
    record: &ExportRecord,
    row: &crate::export_journal::JournalResult,
    mismatch: &dyn Fn() -> CellError,
) -> Result<(), CellError> {
    let (position, commit_seq) = (row.position, row.commit_seq);
    let command = &row.command;
    let result = &row.result;
    let runs = row.runs.as_slice();
    let head = crate::history::replayed_result(store, position)?.ok_or_else(mismatch)?;
    if head.position != position || head.commit_seq != commit_seq || head.command != *command {
        return Err(mismatch());
    }
    let settled = match head.result.as_ref() {
        None => false,
        Some(existing) if existing == result => true,
        Some(_) => return Err(mismatch()),
    };
    let existing = store.read().runs(&command.command_id)?;
    if existing.iter().any(|r| !runs.contains(r)) {
        return Err(mismatch());
    }
    crate::history::restore_run_history(store, record, command, runs, &existing)?;
    let cur: Vec<_> = runs
        .iter()
        .filter(|r| r.generation == command.generation)
        .collect();
    let ok_1 = cur.len() == 1
        && cur.first().is_some_and(|r| {
            r.attempt == 1 && r.consumed_commit_seq.is_none() && &r.outcome == result
        });
    if !(ok_1 || settled && cur.is_empty()) {
        return Err(mismatch());
    }
    if !settled {
        store.conn.execute(
            &format!("UPDATE \"{OUTBOX}\" SET \"result\"=?1 WHERE \"command_id\"=?2 AND \"generation\"=?3"),
            params![canonical_json(result)?, command.command_id, to_i64(command.generation, "generation")?],
        )?;
    }
    outbox_ledger::restore_consumed_runs(
        &store.conn,
        &command.command_id,
        command.generation,
        runs,
        !settled,
    )
}

impl<E: SqlEngine> HostStore<E> {
    pub fn record_late_outcome(
        &mut self,
        scope: &str,
        logical_time: u64,
        command_id: &str,
        proof: DispatchProof,
        ok: bool,
        outcome: &Value,
    ) -> Result<CommitOutcome, CellError> {
        self.apply_system(
            &At {
                world: MAIN_WORLD,
                scope,
                logical_time,
            },
            SystemWrite::Effect(EffectRow::RecordLateOutcome {
                command_id: command_id.to_owned(),
                proof,
                ok,
                outcome: outcome.clone(),
            }),
        )
    }

    pub fn reconcile_outbox(
        &mut self,
        scope: &str,
        logical_time: u64,
        command_id: &str,
        generation: u64,
        decision: ReconciliationDecision,
        confirmed_outcome: Option<&Value>,
    ) -> Result<CommitOutcome, CellError> {
        let fenced_at = self.restore_fence(command_id)?.generation();
        let confirmed_outcome = match confirmed_outcome {
            Some(o) => Some(o.clone()),
            None if matches!(decision, ReconciliationDecision::ConfirmedOutcome { .. }) => self
                .read()
                .pending_command(command_id)?
                .filter(|r| r.command.generation == generation)
                .and_then(|r| r.result),
            None => None,
        };
        self.apply_system(
            &At {
                world: MAIN_WORLD,
                scope,
                logical_time,
            },
            SystemWrite::Effect(EffectRow::ReconcileOutbox {
                command_id: command_id.to_owned(),
                generation,
                decision,
                confirmed_outcome,
                fenced_at,
            }),
        )
    }

    pub fn record_outbox_compensation(
        &mut self,
        scope: &str,
        logical_time: u64,
        command_id: &str,
        generation: u64,
        ok: bool,
    ) -> Result<CommitOutcome, CellError> {
        let fenced_at = self.restore_fence(command_id)?.generation();
        self.apply_system(
            &At {
                world: MAIN_WORLD,
                scope,
                logical_time,
            },
            SystemWrite::Effect(EffectRow::RecordCompensation {
                command_id: command_id.to_owned(),
                generation,
                ok,
                fenced_at,
            }),
        )
    }

    pub(crate) fn pending_late_dispatch_proof(
        &self,
        command_id: &str,
        generation: u64,
    ) -> Result<Option<DispatchProof>, CellError> {
        outbox_ledger::pending_late_dispatch_proof(&self.conn, command_id, generation)
    }

    pub(crate) fn record_head_result(
        &self,
        command_id: &str,
        generation: u64,
        outcome: &Value,
    ) -> Result<bool, CellError> {
        self.write_tx(|| {
            if HostReader::new(&self.conn, &self.model)
                .head_command()?
                .is_none_or(|h| {
                    h.command.command_id != command_id || h.command.generation != generation
                })
            {
                return Ok(false);
            }
            self.store_result(command_id, generation, outcome)
        })
    }

    pub(crate) fn record_parked_in_tx(
        &self,
        command_id: &str,
        generation: u64,
        outcome: &Value,
    ) -> Result<bool, CellError> {
        if HostReader::new(&self.conn, &self.model)
            .pending_command(command_id)?
            .is_none_or(|r| {
                r.queue != Queue::Parked || r.command.generation != generation || r.result.is_some()
            })
        {
            return Ok(false);
        }
        self.store_result(command_id, generation, outcome)
    }

    fn store_result(
        &self,
        command_id: &str,
        generation: u64,
        outcome: &Value,
    ) -> Result<bool, CellError> {
        if outbox_ledger::record_active_outcome(&self.conn, command_id, generation, outcome)?
            != ApplyStatus::Applied
        {
            return Ok(false);
        }
        write_result_and_run(&self.conn, command_id, generation, outcome, false)?;
        Ok(true)
    }
}

impl<E: SqlEngine> Writer<'_, E> {
    pub(crate) fn claim_perform(&self, command_id: &str, generation: u64) -> Result<(), CellError> {
        let (gen_sql, reader) = (
            to_i64(generation, "generation")?,
            HostReader::new(self.conn, self.model),
        );
        let not_pending = || CellError::PerformClaimNotPending {
            command_id: command_id.to_owned(),
            generation,
        };
        let row = match reader.head_command()? {
            Some(h) if h.command.command_id == command_id && h.command.generation == generation => {
                h
            }
            Some(_) | None => reader
                .pending_command(command_id)?
                .filter(|r| r.queue == Queue::Parked && r.command.generation == generation)
                .ok_or_else(not_pending)?,
        };
        let claim_seq = self.conn.query_optional(
            &format!("SELECT \"commit_seq\" FROM \"{PERFORM_CLAIM}\" WHERE \"command_id\"=?1 AND \"generation\"=?2"),
            params![command_id, gen_sql],
            |c| to_u64(c.get::<i64>(0)?, "claim commit_seq"),
        )?;
        if row.queue == Queue::Parked {
            if claim_seq.is_some() {
                return Err(CellError::LedgerCorrupt {
                    seq: row.commit_seq,
                    reason: "parked outbox generation cannot carry a perform claim".to_owned(),
                });
            }
            return Err(CellError::ParkedClaimUnsupported {
                command_id: command_id.to_owned(),
                generation,
            });
        }
        if claim_seq.is_some_and(|c| c < row.commit_seq) {
            return Err(CellError::LedgerCorrupt {
                seq: row.commit_seq,
                reason: "outbox perform claim predates command enqueue".to_owned(),
            });
        }
        if row.result.is_some() {
            return Err(not_pending());
        }
        if claim_seq.is_some() {
            return Err(CellError::PerformAlreadyClaimed {
                command_id: command_id.to_owned(),
                generation,
            });
        }
        let _ =
            outbox_ledger::record_dispatched(self.conn, command_id, generation, self.commit_seq)?;
        self.conn.execute(
            &format!("INSERT INTO \"{PERFORM_CLAIM}\" (\"command_id\",\"generation\",\"commit_seq\") VALUES (?1,?2,?3)"),
            params![command_id, gen_sql, self.commit_seq_sql()?],
        )
    }

    pub(crate) fn reconcile_outbox(
        &self,
        command_id: &str,
        generation: u64,
        decision: ReconciliationDecision,
        confirmed: Option<&Value>,
        fenced_at: Option<u64>,
    ) -> Result<(), CellError> {
        let mut payload = None;
        if let ReconciliationDecision::ConfirmedOutcome { ok, outcome_digest } = decision {
            if let Some(o) = confirmed {
                check_outcome_matches(command_id, generation, o, ok, outcome_digest)?;
                payload = Some(o);
            } else if let Some(pending) = HostReader::new(self.conn, self.model)
                .pending_command(command_id)?
                .filter(|r| r.command.generation == generation)
            {
                let existing =
                    pending
                        .result
                        .as_ref()
                        .ok_or_else(|| CellError::OutboxLedgerRefused {
                            command_id: command_id.to_owned(),
                            generation,
                            refusal: OutboxLedgerRefusal::NotPending,
                        })?;
                check_outcome_matches(command_id, generation, existing, ok, outcome_digest)?;
            }
        }
        if outbox_ledger::record_reconciliation(
            self.conn,
            command_id,
            generation,
            decision,
            self.commit_seq,
            RestoreFence::from_optional(fenced_at),
        )? && let Some(o) = payload
        {
            self.project_active_outcome(command_id, generation, o)?;
        }
        Ok(())
    }

    pub(crate) fn record_late_outcome(
        &self,
        command_id: &str,
        proof: DispatchProof,
        ok: bool,
        outcome: &Value,
    ) -> Result<(), CellError> {
        if outbox_ledger::record_outcome_with_proof(self.conn, command_id, proof, ok, outcome)? {
            self.project_active_outcome(command_id, proof.generation, outcome)?;
        }
        Ok(())
    }

    fn project_active_outcome(
        &self,
        command_id: &str,
        generation: u64,
        outcome: &Value,
    ) -> Result<(), CellError> {
        if HostReader::new(self.conn, self.model)
            .pending_command(command_id)?
            .is_some_and(|r| r.command.generation == generation && r.result.is_none())
        {
            write_result_and_run(self.conn, command_id, generation, outcome, true)?;
        }
        Ok(())
    }

    pub(crate) fn record_compensation(
        &self,
        command_id: &str,
        generation: u64,
        ok: bool,
        fenced_at: Option<u64>,
    ) -> Result<(), CellError> {
        if outbox_ledger::record_compensation(
            self.conn,
            command_id,
            generation,
            ok,
            self.commit_seq,
            RestoreFence::from_optional(fenced_at),
        )? {
            self.conn.execute(
                &format!("UPDATE \"{OUTBOX}\" SET \"consumed_commit_seq\"=?1 WHERE \"command_id\"=?2 AND \"consumed_commit_seq\" IS NULL"),
                params![self.commit_seq_sql()?, command_id],
            )?;
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "native"))]
mod tests {
    use norn_ir::{RuntimeValue as Value, runtime_object};
    use norn_kernel::world::outbox_ledger::{OutboxLedgerRefusal, ReconciliationDecision};

    use super::{
        RestoreFence, check_outcome_matches, restore_consumed_result, write_result_and_run,
    };
    use crate::engine::{MAX_SAFE_INTEGER, NativeEngine, SqlEngine, params};
    use crate::error::CellError;
    use crate::export::ExportRecord;
    use crate::export_journal::JournalResult;
    use crate::model::Model;
    use crate::outbox_ledger;
    use crate::read::RunRecord;
    use crate::store::{
        At, CommitBatch, EffectRow, HostStore, MAIN_WORLD, OutboxCommand, SystemWrite, TimerEntry,
    };
    use crate::system::{META, OUTBOX, PERFORM_CLAIM, RUN};

    const SCOPE: &str = "org_demo/dev";

    fn open_empty() -> Result<HostStore<NativeEngine>, CellError> {
        HostStore::open_in_memory(Model::from_definitions(&[], &[])?)
    }

    fn make_command(command_id: &str, generation: u64, function: &str) -> OutboxCommand {
        OutboxCommand {
            enqueue_position: None,
            command_id: command_id.to_owned(),
            generation,
            idempotency_key: format!("idem-{command_id}-{generation}"),
            deadline: None,
            command: runtime_object! {
                "payload" => runtime_object! {
                    "kind" => "perform",
                    "function" => function,
                    "functionVersion" => "1"
                }
            },
        }
    }

    fn fifo_command(command_id: &str, generation: u64) -> OutboxCommand {
        make_command(command_id, generation, "pay.charge")
    }

    fn parked_command(command_id: &str, generation: u64) -> OutboxCommand {
        make_command(command_id, generation, "norn.decision")
    }

    fn enqueue(
        store: &mut HostStore<NativeEngine>,
        time: u64,
        command: OutboxCommand,
    ) -> Result<u64, CellError> {
        let batch = CommitBatch {
            world: MAIN_WORLD.to_owned(),
            scope: SCOPE.to_owned(),
            logical_time: time,
            effects: vec![EffectRow::Enqueue { command }],
            ..CommitBatch::default()
        };
        let outcome = store.commit_probed_unchecked(&batch, &mut |_| Ok(()))?;
        Ok(outcome.receipt().body.commit_seq)
    }

    fn claim(
        store: &mut HostStore<NativeEngine>,
        time: u64,
        command_id: &str,
        generation: u64,
    ) -> Result<u64, CellError> {
        let at = At {
            world: MAIN_WORLD,
            scope: SCOPE,
            logical_time: time,
        };
        let write = SystemWrite::Effect(EffectRow::ClaimPerform {
            command_id: command_id.to_owned(),
            generation,
        });
        let outcome = store.apply_system(&at, write)?;
        Ok(outcome.receipt().body.commit_seq)
    }

    fn set_outbox_result(
        store: &HostStore<NativeEngine>,
        command_id: &str,
        value: &Value,
    ) -> Result<(), CellError> {
        let encoded = crate::codec::canonical_json(value)?;
        store.conn.execute(
            &format!(
                "UPDATE \"{OUTBOX}\" SET \"result\"=?1 WHERE \"command_id\"=?2 AND \"generation\"=0"
            ),
            params![encoded, command_id],
        )
    }

    fn setup_restore_case(
        ok_val: &Value,
    ) -> Result<(HostStore<NativeEngine>, ExportRecord, JournalResult), CellError> {
        let mut store = open_empty()?;
        let seq = enqueue(&mut store, 10, fifo_command("r1", 0))?;
        let head = store
            .read()
            .pending_command("r1")?
            .ok_or_else(|| CellError::Encoding("missing r1".to_owned()))?;
        let record = store
            .export_record(seq)?
            .ok_or_else(|| CellError::Encoding("missing export record".to_owned()))?;
        let run = RunRecord {
            command_id: "r1".to_owned(),
            generation: 0,
            attempt: 1,
            outcome: ok_val.clone(),
            consumed_commit_seq: None,
        };
        let row = JournalResult {
            position: head.position,
            commit_seq: head.commit_seq,
            command: head.command,
            result: ok_val.clone(),
            runs: vec![run],
        };
        Ok((store, record, row))
    }

    fn check_restore_mismatch(
        store: &mut HostStore<NativeEngine>,
        record: &ExportRecord,
        row: &JournalResult,
    ) {
        let mismatch = || CellError::Encoding("mismatch".to_owned());
        let result = restore_consumed_result(store, record, row, &mismatch);
        assert!(matches!(result, Err(CellError::Encoding(msg)) if msg == "mismatch"));
    }

    #[test]
    fn restore_fence_generation_blocks_and_load_laws() -> Result<(), CellError> {
        assert_eq!(RestoreFence::Unfenced.generation(), None);
        assert_eq!(
            RestoreFence::FencedAt { generation: 0 }.generation(),
            Some(0)
        );
        assert_eq!(
            RestoreFence::FencedAt { generation: 1 }.generation(),
            Some(1)
        );
        assert_eq!(
            RestoreFence::FencedAt { generation: 7 }.generation(),
            Some(7)
        );

        assert!(!RestoreFence::Unfenced.blocks(0));
        assert!(RestoreFence::FencedAt { generation: 2 }.blocks(1));
        assert!(RestoreFence::FencedAt { generation: 2 }.blocks(2));
        assert!(!RestoreFence::FencedAt { generation: 2 }.blocks(3));

        let store = open_empty()?;
        assert_eq!(
            RestoreFence::load(&store.conn, "c0")?,
            RestoreFence::Unfenced
        );

        let set_meta = |cmd: &str, val: &str| {
            store.conn.execute(
                &format!("INSERT OR REPLACE INTO \"{META}\" (\"key\",\"value\") VALUES (?1,?2)"),
                params![format!("restore:perform_fence:{cmd}"), val],
            )
        };
        set_meta("zero", "0")?;
        assert_eq!(
            RestoreFence::load(&store.conn, "zero")?,
            RestoreFence::FencedAt { generation: 0 }
        );
        set_meta("num", "42")?;
        assert_eq!(
            RestoreFence::load(&store.conn, "num")?,
            RestoreFence::FencedAt { generation: 42 }
        );
        let max = u64::try_from(MAX_SAFE_INTEGER).unwrap_or(0);
        set_meta("max", &max.to_string())?;
        assert_eq!(
            RestoreFence::load(&store.conn, "max")?,
            RestoreFence::FencedAt { generation: max }
        );
        let over_max = max.saturating_add(1).to_string();
        for (id, bad) in [
            ("empty", ""),
            ("alpha", "1a"),
            ("lead0", "01"),
            ("lead00", "00"),
            ("over", over_max.as_str()),
        ] {
            set_meta(id, bad)?;
            assert!(
                matches!(
                    RestoreFence::load(&store.conn, id),
                    Err(CellError::LedgerCorrupt { .. })
                ),
                "{id}:{bad}"
            );
        }
        store.conn.execute(
            &format!("INSERT OR REPLACE INTO \"{META}\" (\"key\",\"value\") VALUES (?1,X'37')"),
            params!["restore:perform_fence:blobval"],
        )?;
        assert!(matches!(
            RestoreFence::load(&store.conn, "blobval"),
            Err(CellError::LedgerCorrupt { .. })
        ));
        Ok(())
    }

    #[test]
    fn effect_row_expiry_timer_id_and_outcome_match_laws() -> Result<(), CellError> {
        let sched = EffectRow::Schedule {
            timer: TimerEntry {
                timer_id: "t-sched".to_owned(),
                due: 100,
                timer: runtime_object! {},
            },
        };
        assert_eq!(sched.expiry_timer_id(), Some("t-sched"));
        let cancel = EffectRow::CancelTimer {
            timer_id: "t-cancel".to_owned(),
        };
        assert_eq!(cancel.expiry_timer_id(), Some("t-cancel"));
        let claim_row = EffectRow::ClaimPerform {
            command_id: "c1".to_owned(),
            generation: 0,
        };
        assert_eq!(claim_row.expiry_timer_id(), None);

        let ok_val = runtime_object! { "ok" => true, "v" => 1_i64 };
        let err_val = runtime_object! { "ok" => false, "v" => 1_i64 };
        let ok_digest = outbox_ledger::outcome_digest(&ok_val)?;
        let err_digest = outbox_ledger::outcome_digest(&err_val)?;

        check_outcome_matches("c1", 0, &ok_val, true, ok_digest)?;
        check_outcome_matches("c1", 0, &err_val, false, err_digest)?;
        assert!(matches!(
            check_outcome_matches("c1", 0, &ok_val, false, ok_digest),
            Err(CellError::OutboxLedgerRefused {
                refusal: OutboxLedgerRefusal::OutcomeDiverged,
                ..
            })
        ));
        assert!(matches!(
            check_outcome_matches("c1", 0, &ok_val, true, err_digest),
            Err(CellError::OutboxLedgerRefused {
                refusal: OutboxLedgerRefusal::OutcomeDiverged,
                ..
            })
        ));
        assert!(matches!(
            check_outcome_matches("c1", 0, &ok_val, false, err_digest),
            Err(CellError::OutboxLedgerRefused {
                refusal: OutboxLedgerRefusal::OutcomeDiverged,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn write_result_and_run_and_record_parked_laws() -> Result<(), CellError> {
        let mut store = open_empty()?;
        enqueue(&mut store, 10, fifo_command("f1", 0))?;
        enqueue(&mut store, 11, fifo_command("f2", 0))?;
        enqueue(&mut store, 12, parked_command("p1", 0))?;

        let v1 = runtime_object! { "ok" => true, "step" => 1_i64 };
        let v2 = runtime_object! { "ok" => true, "step" => 2_i64 };

        write_result_and_run(&store.conn, "f1", 0, &v1, true)?;
        assert_eq!(store.read().runs("f1")?.len(), 1);
        write_result_and_run(&store.conn, "f1", 0, &v2, true)?;
        assert_eq!(store.read().runs("f1")?.len(), 1);
        write_result_and_run(&store.conn, "f1", 0, &v2, false)?;
        assert_eq!(store.read().runs("f1")?.len(), 2);

        assert!(!store.record_parked_in_tx("f2", 0, &v1)?);
        assert!(!store.record_parked_in_tx("p1", 1, &v1)?);
        assert!(store.record_parked_in_tx("p1", 0, &v1)?);
        let parked = store
            .read()
            .pending_command("p1")?
            .ok_or_else(|| CellError::Encoding("missing p1".to_owned()))?;
        assert_eq!(parked.result, Some(v1.clone()));
        assert_eq!(store.read().runs("p1")?.len(), 1);
        assert!(!store.record_parked_in_tx("p1", 0, &v2)?);
        assert!(!store.store_result("p1", 0, &v1)?);
        Ok(())
    }

    #[test]
    fn claim_perform_queue_generation_and_sequence_laws() -> Result<(), CellError> {
        let mut store = open_empty()?;
        let seq_f = enqueue(&mut store, 10, fifo_command("f1", 0))?;
        enqueue(&mut store, 11, parked_command("p1", 0))?;

        assert!(matches!(
            claim(&mut store, 12, "f1", 1),
            Err(CellError::PerformClaimNotPending { .. })
        ));
        assert!(matches!(
            claim(&mut store, 12, "p1", 0),
            Err(CellError::ParkedClaimUnsupported { .. })
        ));
        assert!(matches!(
            claim(&mut store, 12, "p1", 1),
            Err(CellError::PerformClaimNotPending { .. })
        ));
        assert!(matches!(
            claim(&mut store, 12, "unknown", 0),
            Err(CellError::PerformClaimNotPending { .. })
        ));

        let claim_seq = claim(&mut store, 13, "f1", 0)?;
        assert!(claim_seq > seq_f);
        assert!(matches!(
            claim(&mut store, 14, "f1", 0),
            Err(CellError::PerformAlreadyClaimed { .. })
        ));

        let seq_sql = i64::try_from(seq_f).unwrap_or(1);
        store.conn.execute(
            &format!("UPDATE \"{PERFORM_CLAIM}\" SET \"commit_seq\"=?1 WHERE \"command_id\"='f1' AND \"generation\"=0"),
            params![seq_sql],
        )?;
        assert!(matches!(
            claim(&mut store, 15, "f1", 0),
            Err(CellError::PerformAlreadyClaimed { .. })
        ));

        let pre_sql = seq_sql.saturating_sub(1);
        store.conn.execute(
            &format!("UPDATE \"{PERFORM_CLAIM}\" SET \"commit_seq\"=?1 WHERE \"command_id\"='f1' AND \"generation\"=0"),
            params![pre_sql],
        )?;
        assert!(matches!(
            claim(&mut store, 16, "f1", 0),
            Err(CellError::LedgerCorrupt { .. })
        ));
        Ok(())
    }

    #[test]
    fn restore_consumed_result_checks_command_and_run_invariants() -> Result<(), CellError> {
        let mismatch = || CellError::Encoding("mismatch".to_owned());
        let ok_val = runtime_object! { "ok" => true, "v" => 10_i64 };
        let other_val = runtime_object! { "ok" => true, "v" => 20_i64 };

        let (mut store, record, row) = setup_restore_case(&ok_val)?;
        restore_consumed_result(&mut store, &record, &row, &mismatch)?;
        assert_eq!(
            store.read().pending_command("r1")?.and_then(|p| p.result),
            Some(ok_val.clone())
        );
        restore_consumed_result(&mut store, &record, &row, &mismatch)?;
        let runs = store.read().runs("r1")?;
        assert_eq!(runs.len(), 1);
        assert_eq!(runs.first().map(|r| &r.outcome), Some(&ok_val));

        let (mut store, record, mut bad_seq) = setup_restore_case(&ok_val)?;
        bad_seq.commit_seq = bad_seq.commit_seq.saturating_add(1);
        check_restore_mismatch(&mut store, &record, &bad_seq);

        let (mut store, record, mut bad_cmd) = setup_restore_case(&ok_val)?;
        bad_cmd.command.idempotency_key = "different".to_owned();
        check_restore_mismatch(&mut store, &record, &bad_cmd);

        let (mut store, record, mut empty_runs) = setup_restore_case(&ok_val)?;
        empty_runs.runs.clear();
        check_restore_mismatch(&mut store, &record, &empty_runs);

        let (mut store, record, mut bad_attempt) = setup_restore_case(&ok_val)?;
        if let Some(first) = bad_attempt.runs.first_mut() {
            first.attempt = 2;
        }
        check_restore_mismatch(&mut store, &record, &bad_attempt);

        let (mut store, record, mut bad_consumed) = setup_restore_case(&ok_val)?;
        let encoded_ok = crate::codec::canonical_json(&ok_val)?;
        store.conn.execute(
            &format!("INSERT INTO \"{RUN}\" (\"command_id\",\"generation\",\"attempt\",\"outcome\",\"consumed_commit_seq\") VALUES ('r1',0,1,?1,9)"),
            params![encoded_ok],
        )?;
        if let Some(first) = bad_consumed.runs.first_mut() {
            first.consumed_commit_seq = Some(9);
        }
        check_restore_mismatch(&mut store, &record, &bad_consumed);

        let (mut store, record, mut bad_outcome) = setup_restore_case(&ok_val)?;
        if let Some(first) = bad_outcome.runs.first_mut() {
            first.outcome = other_val;
        }
        check_restore_mismatch(&mut store, &record, &bad_outcome);
        Ok(())
    }

    #[test]
    fn restore_consumed_result_checks_settled_and_existing_runs() -> Result<(), CellError> {
        let mismatch = || CellError::Encoding("mismatch".to_owned());
        let ok_val = runtime_object! { "ok" => true, "v" => 10_i64 };
        let other_val = runtime_object! { "ok" => true, "v" => 20_i64 };

        let (mut store, record, mut settled_legacy) = setup_restore_case(&ok_val)?;
        set_outbox_result(&store, "r1", &ok_val)?;
        settled_legacy.runs.clear();
        restore_consumed_result(&mut store, &record, &settled_legacy, &mismatch)?;

        let (mut store, record, row_diff) = setup_restore_case(&ok_val)?;
        set_outbox_result(&store, "r1", &other_val)?;
        check_restore_mismatch(&mut store, &record, &row_diff);

        let (mut store, record, mut settled_bad_run) = setup_restore_case(&ok_val)?;
        set_outbox_result(&store, "r1", &ok_val)?;
        if let Some(first) = settled_bad_run.runs.first_mut() {
            first.outcome = other_val;
        }
        check_restore_mismatch(&mut store, &record, &settled_bad_run);

        let (mut store, record, mut missing_existing_run) = setup_restore_case(&ok_val)?;
        write_result_and_run(&store.conn, "r1", 0, &ok_val, false)?;
        missing_existing_run.runs.clear();
        check_restore_mismatch(&mut store, &record, &missing_existing_run);
        Ok(())
    }

    #[test]
    fn reconcile_outbox_confirmed_reissue_and_divergence_laws() -> Result<(), CellError> {
        let ok_val = runtime_object! { "ok" => true, "v" => 1_i64 };
        let other_val = runtime_object! { "ok" => true, "v" => 2_i64 };
        let ok_digest = outbox_ledger::outcome_digest(&ok_val)?;
        let decision = ReconciliationDecision::ConfirmedOutcome {
            ok: true,
            outcome_digest: ok_digest,
        };

        let mut s1 = open_empty()?;
        enqueue(&mut s1, 10, fifo_command("c1", 0))?;
        claim(&mut s1, 11, "c1", 0)?;
        set_outbox_result(&s1, "c1", &ok_val)?;
        assert!(
            s1.reconcile_outbox(SCOPE, 12, "c1", 1, decision, None)
                .is_err()
        );
        let outcome = s1.reconcile_outbox(SCOPE, 13, "c1", 0, decision, None)?;
        let rec = s1
            .export_record(outcome.receipt().body.commit_seq)?
            .ok_or_else(|| CellError::Encoding("missing reconcile record".to_owned()))?;
        assert!(matches!(
            rec.batch.effects.first(),
            Some(EffectRow::ReconcileOutbox {
                confirmed_outcome: Some(val),
                ..
            }) if val == &ok_val
        ));

        let mut s2 = open_empty()?;
        enqueue(&mut s2, 10, fifo_command("c2", 0))?;
        claim(&mut s2, 11, "c2", 0)?;
        set_outbox_result(&s2, "c2", &ok_val)?;
        let reissue = ReconciliationDecision::AuthorizeReissue { next_generation: 1 };
        let outcome = s2.reconcile_outbox(SCOPE, 12, "c2", 0, reissue, None)?;
        let rec = s2
            .export_record(outcome.receipt().body.commit_seq)?
            .ok_or_else(|| CellError::Encoding("missing reissue record".to_owned()))?;
        assert!(matches!(
            rec.batch.effects.first(),
            Some(EffectRow::ReconcileOutbox {
                confirmed_outcome: None,
                ..
            })
        ));

        let mut s3 = open_empty()?;
        enqueue(&mut s3, 10, fifo_command("c3", 0))?;
        claim(&mut s3, 11, "c3", 0)?;
        set_outbox_result(&s3, "c3", &other_val)?;
        let at = At {
            world: MAIN_WORLD,
            scope: SCOPE,
            logical_time: 12,
        };
        let bad_reconcile = SystemWrite::Effect(EffectRow::ReconcileOutbox {
            command_id: "c3".to_owned(),
            generation: 0,
            decision,
            confirmed_outcome: None,
            fenced_at: None,
        });
        assert!(matches!(
            s3.apply_system(&at, bad_reconcile),
            Err(CellError::OutboxLedgerRefused {
                refusal: OutboxLedgerRefusal::OutcomeDiverged,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn late_outcome_projection_and_compensation_laws() -> Result<(), CellError> {
        let ok_val = runtime_object! { "ok" => true, "v" => 1_i64 };
        let other_val = runtime_object! { "ok" => true, "v" => 2_i64 };

        let mut s4 = open_empty()?;
        enqueue(&mut s4, 10, fifo_command("c4", 0))?;
        claim(&mut s4, 11, "c4", 0)?;
        let proof = s4
            .read()
            .outbox_ledger("c4")?
            .and_then(|l| l.active().dispatch())
            .ok_or_else(|| CellError::Encoding("missing dispatch proof".to_owned()))?;
        let _outcome = s4.record_late_outcome(SCOPE, 12, "c4", proof, true, &ok_val)?;
        assert_eq!(
            s4.read().pending_command("c4")?.and_then(|p| p.result),
            Some(ok_val.clone())
        );
        assert_eq!(s4.read().runs("c4")?.len(), 1);

        let mut s5 = open_empty()?;
        enqueue(&mut s5, 10, fifo_command("c5", 0))?;
        claim(&mut s5, 11, "c5", 0)?;
        let proof5 = s5
            .read()
            .outbox_ledger("c5")?
            .and_then(|l| l.active().dispatch())
            .ok_or_else(|| CellError::Encoding("missing dispatch proof 5".to_owned()))?;
        set_outbox_result(&s5, "c5", &other_val)?;
        let _outcome = s5.record_late_outcome(SCOPE, 12, "c5", proof5, true, &ok_val)?;
        assert_eq!(
            s5.read().pending_command("c5")?.and_then(|p| p.result),
            Some(other_val)
        );
        assert_eq!(s5.read().runs("c5")?.len(), 0);

        let mut s6 = open_empty()?;
        enqueue(&mut s6, 10, fifo_command("c6", 0))?;
        claim(&mut s6, 11, "c6", 0)?;
        let _outcome = s6.reconcile_outbox(
            SCOPE,
            12,
            "c6",
            0,
            ReconciliationDecision::RequireCompensation,
            None,
        )?;
        let _outcome = s6.record_outbox_compensation(SCOPE, 13, "c6", 0, true)?;
        assert!(s6.read().pending_command("c6")?.is_none());
        Ok(())
    }
}
