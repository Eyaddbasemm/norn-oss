#![deny(clippy::default_numeric_fallback)]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum SliceLimitKind {
    Depth,
    Records,
    Bytes,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct SliceRefusal {
    pub(crate) kind: SliceLimitKind,
    pub(crate) limit: u64,
    pub(crate) actual: u64,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, Clone, PartialEq, Eq))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct SliceMeterCore {
    pub(crate) max_records: u32,
    pub(crate) max_bytes: u64,
    pub(crate) max_depth: u32,
    pub(crate) records: u32,
    pub(crate) bytes: u64,
    pub(crate) refused: Option<SliceRefusal>,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct Digest256 {
    pub(crate) words: (u64, u64, u64, u64),
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct EngineWindow {
    pub(crate) storage: u32,
    pub(crate) reads_through: u32,
    pub(crate) upgrades_from: u32,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum StoredStamp<'a> {
    Fresh,
    Unstamped,
    Stamped { format: &'a str, storage: u32 },
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum ReleaseAdmission {
    Fresh,
    Current,
    Upgrade { from: u32 },
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum ReleaseRejection {
    InvalidEngineWindow,
    UnknownVersion,
    Downgrade { cell: u32, reads_through: u32 },
    UpgradeUnsupported { cell: u32, engine_storage: u32 },
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, Clone, PartialEq, Eq))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct SourceReceiptClaim<'a> {
    pub(crate) engine_storage: u32,
    pub(crate) schema_version: u32,
    pub(crate) lock_format: &'a str,
    pub(crate) dependency_digest: Digest256,
    pub(crate) artifact_set_digest: Digest256,
    pub(crate) limit_profile_digest: Digest256,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, Clone, PartialEq, Eq))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct ActiveSourceEnvironment<'a> {
    pub(crate) engine: EngineWindow,
    pub(crate) min_evidence_engine: u32,
    pub(crate) schema_version: u32,
    pub(crate) lock_format: &'a str,
    pub(crate) dependency_digest: Digest256,
    pub(crate) artifact_set_digest: Digest256,
    pub(crate) limit_profile_digest: Digest256,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum SourceEvidenceRejection {
    InvalidEngineWindow,
    IncompatibleEngine(ReleaseRejection),
    StaleEngineEvidence {
        receipt_engine: u32,
        min_evidence_engine: u32,
    },
    SchemaVersionDrift {
        active: u32,
        receipt: u32,
    },
    UnsupportedLockFormat,
    DependencyDigestDrift,
    ArtifactSetDrift,
    LimitProfileDrift,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct ExecutionBounds {
    pub(crate) fuel_limit: u64,
    pub(crate) max_slice_records: u32,
    pub(crate) max_slice_bytes: u64,
    pub(crate) max_slice_depth: u32,
    pub(crate) max_output_bytes: u64,
    pub(crate) max_events: u32,
    pub(crate) max_commands: u32,
    pub(crate) max_timers: u32,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum BoundsRejection {
    InvalidEngineWindow,
    IncompatibleEngine(ReleaseRejection),
    LoosenedFuelLimit { runtime: u64, admitted: u64 },
    LoosenedSliceRecords { runtime: u32, admitted: u32 },
    LoosenedSliceBytes { runtime: u64, admitted: u64 },
    LoosenedSliceDepth { runtime: u32, admitted: u32 },
    LoosenedOutputBytes { runtime: u64, admitted: u64 },
    LoosenedMaxEvents { runtime: u32, admitted: u32 },
    LoosenedMaxCommands { runtime: u32, admitted: u32 },
    LoosenedMaxTimers { runtime: u32, admitted: u32 },
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct EnvelopeBoundRefusal {
    pub(crate) limit: u64,
    pub(crate) actual: u64,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum EnvelopeCountKind {
    Events,
    Commands,
    Timers,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct EnvelopeCountCaps {
    pub(crate) max_events: u32,
    pub(crate) max_commands: u32,
    pub(crate) max_timers: u32,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct EnvelopeCounts {
    pub(crate) events: u32,
    pub(crate) commands: u32,
    pub(crate) timers: u32,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct EnvelopeCountRefusal {
    pub(crate) kind: EnvelopeCountKind,
    pub(crate) limit: u32,
    pub(crate) actual: u32,
}

#[cfg(verus_keep_ghost)]
verus! {
    #[verifier::verify]
    impl SliceMeterCore {
        pub(crate) open spec fn wf(self) -> bool {
            self.records <= self.max_records && self.bytes <= self.max_bytes
        }

        pub(crate) open spec fn admits(self, canonical_bytes: u64, depth: u32) -> bool {
            self.refused is None
                && depth <= self.max_depth
                && self.records as int + 1 <= self.max_records as int
                && self.bytes as int + canonical_bytes as int <= self.max_bytes as int
        }

        pub(crate) open spec fn keeps_refusal(self, next: Self, result: Result<(), SliceRefusal>) -> bool {
            self.refused matches Some(first) ==> result == Err(first)
                && next.refused == self.refused
        }
    }

    pub(crate) open spec fn digest_nonzero(d: Digest256) -> bool {
        d.words.0 != 0_u64 || d.words.1 != 0_u64 || d.words.2 != 0_u64 || d.words.3 != 0_u64
    }

    pub(crate) open spec fn engine_window_valid(engine: EngineWindow) -> bool {
        engine.upgrades_from > 0_u32
            && engine.upgrades_from <= engine.storage
            && engine.storage <= engine.reads_through
    }

    pub(crate) open spec fn storage_order_spec(
        cell: u32,
        engine: EngineWindow,
    ) -> Result<ReleaseAdmission, ReleaseRejection> {
        if !engine_window_valid(engine) {
            Err(ReleaseRejection::InvalidEngineWindow)
        } else if cell == 0_u32 {
            Err(ReleaseRejection::UnknownVersion)
        } else if cell > engine.reads_through {
            Err(ReleaseRejection::Downgrade {
                cell,
                reads_through: engine.reads_through,
            })
        } else if cell < engine.upgrades_from {
            Err(ReleaseRejection::UpgradeUnsupported {
                cell,
                engine_storage: engine.storage,
            })
        } else if cell >= engine.storage {
            Ok(ReleaseAdmission::Current)
        } else {
            Ok(ReleaseAdmission::Upgrade { from: cell })
        }
    }

    pub(crate) open spec fn admit_release_spec(
        stored: StoredStamp,
        engine: EngineWindow,
    ) -> Result<ReleaseAdmission, ReleaseRejection> {
        if !engine_window_valid(engine) {
            Err(ReleaseRejection::InvalidEngineWindow)
        } else {
            match stored {
                StoredStamp::Fresh => Ok(ReleaseAdmission::Fresh),
                StoredStamp::Unstamped => storage_order_spec(1_u32, engine),
                StoredStamp::Stamped { format, storage } => {
                    if format@ != "norn.cell.engine/1"@ || storage == 0_u32 {
                        Err(ReleaseRejection::UnknownVersion)
                    } else {
                        storage_order_spec(storage, engine)
                    }
                }
            }
        }
    }

    pub(crate) open spec fn source_environment_valid(active: ActiveSourceEnvironment) -> bool {
        engine_window_valid(active.engine)
            && active.min_evidence_engine >= active.engine.upgrades_from
            && active.min_evidence_engine <= active.engine.reads_through
            && active.schema_version > 0_u32
            && active.lock_format@ == "norn-pack-lock/2"@
            && digest_nonzero(active.dependency_digest)
            && digest_nonzero(active.artifact_set_digest)
            && digest_nonzero(active.limit_profile_digest)
    }

    pub(crate) open spec fn source_evidence_compatible_spec(
        active: ActiveSourceEnvironment,
        receipt: SourceReceiptClaim,
    ) -> bool {
        source_environment_valid(active)
            && (storage_order_spec(receipt.engine_storage, active.engine) is Ok)
            && receipt.engine_storage >= active.min_evidence_engine
            && receipt.schema_version == active.schema_version
            && receipt.lock_format@ == active.lock_format@
            && receipt.dependency_digest == active.dependency_digest
            && receipt.artifact_set_digest == active.artifact_set_digest
            && receipt.limit_profile_digest == active.limit_profile_digest
    }

    pub(crate) open spec fn bounds_no_looser_spec(
        runtime: ExecutionBounds,
        admitted: ExecutionBounds,
    ) -> bool {
        runtime.fuel_limit <= admitted.fuel_limit
            && runtime.max_slice_records <= admitted.max_slice_records
            && runtime.max_slice_bytes <= admitted.max_slice_bytes
            && runtime.max_slice_depth <= admitted.max_slice_depth
            && runtime.max_output_bytes <= admitted.max_output_bytes
            && runtime.max_events <= admitted.max_events
            && runtime.max_commands <= admitted.max_commands
            && runtime.max_timers <= admitted.max_timers
    }

    pub(crate) open spec fn envelope_bound_admits(
        max_output_bytes: u64,
        serialized_bytes: u64,
    ) -> bool {
        serialized_bytes <= max_output_bytes
    }

    pub(crate) open spec fn envelope_counts_admit(
        caps: EnvelopeCountCaps,
        counts: EnvelopeCounts,
    ) -> bool {
        counts.events <= caps.max_events
            && counts.commands <= caps.max_commands
            && counts.timers <= caps.max_timers
    }

    #[verifier::verify]
    proof fn refused_slice_stays_refused(
        state: SliceMeterCore,
        next: SliceMeterCore,
        later: SliceMeterCore,
        result: Result<(), SliceRefusal>,
        retry: Result<(), SliceRefusal>,
    )
        requires
            state.refused is Some,
            state.keeps_refusal(next, result),
            next.keeps_refusal(later, retry),
        ensures
            state.refused matches Some(first) ==> result == Err(first) && retry == Err(first),
            later.refused == state.refused,
    {}

    #[verifier::verify]
    proof fn slice_overflow_refuses(
        state: SliceMeterCore, canonical_bytes: u64, depth: u32, result: Result<(), SliceRefusal>,
    )
        requires (result is Ok) == state.admits(canonical_bytes, depth),
        ensures
            state.records == u32::MAX ==> result is Err,
            state.bytes as int + canonical_bytes as int > u64::MAX as int ==> result is Err,
    {}

    #[verifier::verify]
    pub(crate) proof fn upgrade_invalidates_stale_source_evidence(
        before: ActiveSourceEnvironment,
        after: ActiveSourceEnvironment,
        receipt: SourceReceiptClaim,
    )
        requires
            source_evidence_compatible_spec(before, receipt),
            after.min_evidence_engine > receipt.engine_storage
                || after.schema_version != before.schema_version
                || after.dependency_digest != before.dependency_digest
                || after.artifact_set_digest != before.artifact_set_digest
                || after.limit_profile_digest != before.limit_profile_digest
                || after.engine.upgrades_from > receipt.engine_storage,
        ensures
            !source_evidence_compatible_spec(after, receipt),
    {}

    #[verifier::verify]
    pub(crate) proof fn bounds_tightening_is_transitive(
        inner: ExecutionBounds,
        middle: ExecutionBounds,
        outer: ExecutionBounds,
    )
        requires
            bounds_no_looser_spec(inner, middle),
            bounds_no_looser_spec(middle, outer),
        ensures
            bounds_no_looser_spec(inner, outer),
    {}
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == (left == right),
))]
pub(crate) const fn same_digest(left: Digest256, right: Digest256) -> bool {
    left.words.0 == right.words.0
        && left.words.1 == right.words.1
        && left.words.2 == right.words.2
        && left.words.3 == right.words.3
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == digest_nonzero(d),
))]
pub(crate) const fn is_nonzero_digest(d: Digest256) -> bool {
    d.words.0 != 0_u64 || d.words.1 != 0_u64 || d.words.2 != 0_u64 || d.words.3 != 0_u64
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == storage_order_spec(cell, engine),
))]
pub(crate) const fn order_engine_storage(
    cell: u32,
    engine: EngineWindow,
) -> Result<ReleaseAdmission, ReleaseRejection> {
    if engine.upgrades_from == 0_u32
        || engine.upgrades_from > engine.storage
        || engine.storage > engine.reads_through
    {
        return Err(ReleaseRejection::InvalidEngineWindow);
    }
    if cell == 0_u32 {
        return Err(ReleaseRejection::UnknownVersion);
    }
    if cell > engine.reads_through {
        return Err(ReleaseRejection::Downgrade {
            cell,
            reads_through: engine.reads_through,
        });
    }
    if cell < engine.upgrades_from {
        return Err(ReleaseRejection::UpgradeUnsupported {
            cell,
            engine_storage: engine.storage,
        });
    }
    if cell >= engine.storage {
        Ok(ReleaseAdmission::Current)
    } else {
        Ok(ReleaseAdmission::Upgrade { from: cell })
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == admit_release_spec(stored, engine),
))]
pub(crate) fn admit_engine_release(
    stored: StoredStamp<'_>,
    engine: EngineWindow,
) -> Result<ReleaseAdmission, ReleaseRejection> {
    if engine.upgrades_from == 0_u32
        || engine.upgrades_from > engine.storage
        || engine.storage > engine.reads_through
    {
        return Err(ReleaseRejection::InvalidEngineWindow);
    }
    match stored {
        StoredStamp::Fresh => Ok(ReleaseAdmission::Fresh),
        StoredStamp::Unstamped => order_engine_storage(1_u32, engine),
        StoredStamp::Stamped { format, storage } => {
            if format != "norn.cell.engine/1" || storage == 0_u32 {
                return Err(ReleaseRejection::UnknownVersion);
            }
            order_engine_storage(storage, engine)
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    (r is Ok) == source_evidence_compatible_spec(*active, *receipt),
    r matches Ok(admission) ==> Ok(admission) == storage_order_spec(receipt.engine_storage, active.engine),
))]
pub(crate) fn check_source_evidence_compatibility(
    active: &ActiveSourceEnvironment<'_>,
    receipt: &SourceReceiptClaim<'_>,
) -> Result<ReleaseAdmission, SourceEvidenceRejection> {
    if active.engine.upgrades_from == 0_u32
        || active.engine.upgrades_from > active.engine.storage
        || active.engine.storage > active.engine.reads_through
        || active.min_evidence_engine < active.engine.upgrades_from
        || active.min_evidence_engine > active.engine.reads_through
        || active.schema_version == 0_u32
        || !is_nonzero_digest(active.dependency_digest)
        || !is_nonzero_digest(active.artifact_set_digest)
        || !is_nonzero_digest(active.limit_profile_digest)
    {
        return Err(SourceEvidenceRejection::InvalidEngineWindow);
    }
    if active.lock_format != "norn-pack-lock/2" || receipt.lock_format != active.lock_format {
        return Err(SourceEvidenceRejection::UnsupportedLockFormat);
    }
    let admission = match order_engine_storage(receipt.engine_storage, active.engine) {
        Ok(admission) => admission,
        Err(reason) => return Err(SourceEvidenceRejection::IncompatibleEngine(reason)),
    };
    if receipt.engine_storage < active.min_evidence_engine {
        return Err(SourceEvidenceRejection::StaleEngineEvidence {
            receipt_engine: receipt.engine_storage,
            min_evidence_engine: active.min_evidence_engine,
        });
    }
    if receipt.schema_version != active.schema_version {
        return Err(SourceEvidenceRejection::SchemaVersionDrift {
            active: active.schema_version,
            receipt: receipt.schema_version,
        });
    }
    if !same_digest(receipt.dependency_digest, active.dependency_digest) {
        return Err(SourceEvidenceRejection::DependencyDigestDrift);
    }
    if !same_digest(receipt.artifact_set_digest, active.artifact_set_digest) {
        return Err(SourceEvidenceRejection::ArtifactSetDrift);
    }
    if !same_digest(receipt.limit_profile_digest, active.limit_profile_digest) {
        return Err(SourceEvidenceRejection::LimitProfileDrift);
    }
    Ok(admission)
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    (r is Ok) == bounds_no_looser_spec(runtime, admitted),
))]
pub(crate) const fn check_bounds_not_loosened(
    runtime: ExecutionBounds,
    admitted: ExecutionBounds,
) -> Result<(), BoundsRejection> {
    if runtime.fuel_limit > admitted.fuel_limit {
        return Err(BoundsRejection::LoosenedFuelLimit {
            runtime: runtime.fuel_limit,
            admitted: admitted.fuel_limit,
        });
    }
    if runtime.max_slice_records > admitted.max_slice_records {
        return Err(BoundsRejection::LoosenedSliceRecords {
            runtime: runtime.max_slice_records,
            admitted: admitted.max_slice_records,
        });
    }
    if runtime.max_slice_bytes > admitted.max_slice_bytes {
        return Err(BoundsRejection::LoosenedSliceBytes {
            runtime: runtime.max_slice_bytes,
            admitted: admitted.max_slice_bytes,
        });
    }
    if runtime.max_slice_depth > admitted.max_slice_depth {
        return Err(BoundsRejection::LoosenedSliceDepth {
            runtime: runtime.max_slice_depth,
            admitted: admitted.max_slice_depth,
        });
    }
    if runtime.max_output_bytes > admitted.max_output_bytes {
        return Err(BoundsRejection::LoosenedOutputBytes {
            runtime: runtime.max_output_bytes,
            admitted: admitted.max_output_bytes,
        });
    }
    if runtime.max_events > admitted.max_events {
        return Err(BoundsRejection::LoosenedMaxEvents {
            runtime: runtime.max_events,
            admitted: admitted.max_events,
        });
    }
    if runtime.max_commands > admitted.max_commands {
        return Err(BoundsRejection::LoosenedMaxCommands {
            runtime: runtime.max_commands,
            admitted: admitted.max_commands,
        });
    }
    if runtime.max_timers > admitted.max_timers {
        return Err(BoundsRejection::LoosenedMaxTimers {
            runtime: runtime.max_timers,
            admitted: admitted.max_timers,
        });
    }
    Ok(())
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    (r is Ok) == ((admit_release_spec(stored, engine) is Ok)
        && bounds_no_looser_spec(runtime, admitted)),
    r matches Ok(admission) ==> Ok(admission) == admit_release_spec(stored, engine),
))]
pub(crate) fn admit_execution_bounds(
    stored: StoredStamp<'_>,
    engine: EngineWindow,
    runtime: ExecutionBounds,
    admitted: ExecutionBounds,
) -> Result<ReleaseAdmission, BoundsRejection> {
    if engine.upgrades_from == 0_u32
        || engine.upgrades_from > engine.storage
        || engine.storage > engine.reads_through
    {
        return Err(BoundsRejection::InvalidEngineWindow);
    }
    let admission = match admit_engine_release(stored, engine) {
        Ok(admission) => admission,
        Err(reason) => return Err(BoundsRejection::IncompatibleEngine(reason)),
    };
    match check_bounds_not_loosened(runtime, admitted) {
        Ok(()) => Ok(admission),
        Err(reason) => Err(reason),
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    (r is Ok) == envelope_bound_admits(max_output_bytes, serialized_bytes),
    r matches Err(refused) ==> refused.limit == max_output_bytes && refused.actual == serialized_bytes
        && serialized_bytes > max_output_bytes,
))]
pub(crate) const fn check_envelope_bound(
    max_output_bytes: u64,
    serialized_bytes: u64,
) -> Result<(), EnvelopeBoundRefusal> {
    if serialized_bytes > max_output_bytes {
        return Err(EnvelopeBoundRefusal {
            limit: max_output_bytes,
            actual: serialized_bytes,
        });
    }
    Ok(())
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    (r is Ok) == envelope_counts_admit(caps, counts),
    r matches Err(refused) ==> refused.actual > refused.limit,
))]
pub(crate) const fn check_envelope_counts(
    caps: EnvelopeCountCaps,
    counts: EnvelopeCounts,
) -> Result<(), EnvelopeCountRefusal> {
    if counts.events > caps.max_events {
        return Err(EnvelopeCountRefusal {
            kind: EnvelopeCountKind::Events,
            limit: caps.max_events,
            actual: counts.events,
        });
    }
    if counts.commands > caps.max_commands {
        return Err(EnvelopeCountRefusal {
            kind: EnvelopeCountKind::Commands,
            limit: caps.max_commands,
            actual: counts.commands,
        });
    }
    if counts.timers > caps.max_timers {
        return Err(EnvelopeCountRefusal {
            kind: EnvelopeCountKind::Timers,
            limit: caps.max_timers,
            actual: counts.timers,
        });
    }
    Ok(())
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl SliceMeterCore {
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        r.wf(), r.max_records == max_records, r.max_bytes == max_bytes, r.max_depth == max_depth,
        r.records == 0, r.bytes == 0, r.refused is None,
    ))]
    pub(crate) const fn new(max_records: u32, max_bytes: u64, max_depth: u32) -> Self {
        Self {
            max_records,
            max_bytes,
            max_depth,
            records: 0,
            bytes: 0,
            refused: None,
        }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(),
            final(self).max_records == old(self).max_records,
            final(self).max_bytes == old(self).max_bytes,
            final(self).max_depth == old(self).max_depth,
            (r is Ok) == old(self).admits(canonical_bytes, depth),
            r is Ok ==> final(self).records as int == old(self).records as int + 1
                && final(self).bytes as int == old(self).bytes as int + canonical_bytes as int
                && final(self).refused is None,
            r matches Err(refused) ==> final(self).records == old(self).records
                && final(self).bytes == old(self).bytes && final(self).refused == Some(refused),
            old(self).keeps_refusal(*final(self), r),
    ))]
    pub(crate) fn admit_record(
        &mut self,
        canonical_bytes: u64,
        depth: u32,
    ) -> Result<(), SliceRefusal> {
        if let Some(refused) = self.refused {
            return Err(refused);
        }
        let refused = if depth > self.max_depth {
            SliceRefusal {
                kind: SliceLimitKind::Depth,
                limit: u64::from(self.max_depth),
                actual: u64::from(depth),
            }
        } else if self.records >= self.max_records {
            SliceRefusal {
                kind: SliceLimitKind::Records,
                limit: u64::from(self.max_records),
                actual: u64::from(self.records).saturating_add(1),
            }
        } else {
            let actual = match self.bytes.checked_add(canonical_bytes) {
                Some(bytes) if bytes <= self.max_bytes => {
                    self.records = self.records.saturating_add(1);
                    self.bytes = bytes;
                    return Ok(());
                }
                Some(bytes) => bytes,
                None => u64::MAX,
            };
            SliceRefusal {
                kind: SliceLimitKind::Bytes,
                limit: self.max_bytes,
                actual,
            }
        };
        self.refused = Some(refused);
        Err(refused)
    }
}
