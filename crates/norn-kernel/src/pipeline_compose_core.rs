#![deny(clippy::default_numeric_fallback)]
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]

#[cfg(verus_keep_ghost)]
#[path = "commit_versions.rs"]
mod commit_versions;
#[cfg(verus_keep_ghost)]
#[path = "action_commit/ifc_core.rs"]
mod ifc_core;
#[cfg(verus_keep_ghost)]
#[path = "limits_core.rs"]
mod limits_core;
#[cfg(verus_keep_ghost)]
#[path = "read_token_check.rs"]
mod read_token_check;
#[cfg(verus_keep_ghost)]
#[path = "timer_schedule.rs"]
mod timer_schedule;
#[cfg(verus_keep_ghost)]
#[path = "action_commit/v2_claims_core.rs"]
mod v2_claims_core;
#[cfg(verus_keep_ghost)]
#[path = "action_commit/v2_replay_core.rs"]
mod v2_replay_core;

#[cfg(not(verus_keep_ghost))]
use crate::action_commit::{ifc_core, v2_claims_core, v2_replay_core};
#[cfg(not(verus_keep_ghost))]
use crate::commit_versions;
#[cfg(not(verus_keep_ghost))]
use crate::limits_core;
#[cfg(not(verus_keep_ghost))]
use crate::read_token_check;
#[cfg(not(verus_keep_ghost))]
use crate::timer_schedule;

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct StorageWindow {
    pub storage: u32,
    pub reads_through: u32,
    pub upgrades_from: u32,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum StorageAdmission {
    Fresh,
    Current,
    Upgrade { from: u32 },
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ReplayDeltaShape {
    pub consume: usize,
    pub produce: usize,
    pub pin: usize,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ReplayClaimDigest<'a> {
    Unclaimed,
    Digest(&'a str),
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ReplayComputedDigest<'a> {
    Unavailable,
    Digest(&'a str),
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ReplayTrace<'a> {
    pub trace_id: &'a str,
    pub intent_ref: Option<&'a str>,
    pub session_digest: Option<&'a str>,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ReplayCall<'a> {
    pub action_id: &'a str,
    pub object_type: &'a str,
    pub object_key: &'a str,
    pub actor: &'a str,
    pub rule_binding: Option<&'a str>,
    pub trace: Option<ReplayTrace<'a>>,
    pub claim_binding: ReplayClaimDigest<'a>,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ReplayAuthorizedCall<'a> {
    pub identity: ReplayCall<'a>,
    pub slot: &'a str,
    pub turn: &'a str,
    pub artifact: Option<&'a str>,
    pub version: Option<&'a str>,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ReplayStoredRecord<'a> {
    Empty,
    Present {
        committed_version: u64,
        identity: ReplayCall<'a>,
        stored_payload: &'a str,
    },
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ReadContext {
    Matched,
    Mismatch,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ReadFidelity {
    ExactComplete,
    Degraded,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ReadRequirement {
    Any,
    Exact,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum EndpointsVisibility {
    Visible,
    Hidden,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ClearanceMask {
    Known(u64),
    Unavailable,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ClaimKeyMode {
    Consume,
    Produce,
    Pin,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ClaimKeyState {
    Absent,
    Live,
    Pinned,
    Consumed,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ComposedCommitInput<'a> {
    pub cell_storage: u32,
    pub engine: StorageWindow,
    pub max_output_bytes: u64,
    pub serialized_bytes: u64,
    pub approved_call: ReplayAuthorizedCall<'a>,
    pub submitted_call: ReplayAuthorizedCall<'a>,
    pub approved_input: &'a str,
    pub submitted_payload: &'a str,
    pub computed_digest: ReplayComputedDigest<'a>,
    pub claim_delta: ReplayDeltaShape,
    pub stored_replay: ReplayStoredRecord<'a>,
    pub read_context: ReadContext,
    pub read_fidelity: ReadFidelity,
    pub read_requirement: ReadRequirement,
    pub actor_clearance: u64,
    pub created_schema_markings: u64,
    pub edge_markings: ClearanceMask,
    pub endpoints_visibility: EndpointsVisibility,
    pub claim_mode: ClaimKeyMode,
    pub claim_state: ClaimKeyState,
    pub claim_version: u64,
    pub aliased_claim_mode: Option<ClaimKeyMode>,
    pub active_generation: u64,
    pub request_generation: u64,
    pub expected_version: u64,
    pub current_version: u64,
    pub staged_source_version: Option<u64>,
    pub publication_sources: &'a [(&'a str, u64)],
    pub live_source_versions: &'a [u64],
    pub previous_dispatch: Option<(u64, u32)>,
    pub retry_delay_ms: u64,
    pub retry_cap_ms: u64,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
enum StorageStageRefusal {
    Release(limits_core::ReleaseRejection),
    Envelope(limits_core::EnvelopeBoundRefusal),
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
enum ReplayStageRefusal {
    Duplicate { committed_version: u64 },
    Mismatch,
    DigestUnbound,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
enum IfcStageRefusal {
    ReadTokenRejected,
    ClearanceDenied,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
enum VersionStageRefusal {
    StaleGeneration { request: u64, active: u64 },
    Conflict { expected: u64, current: u64 },
    Overflow,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ComposedCommitRefusal {
    InvalidEngineWindow,
    UnknownStorageVersion,
    StorageDowngrade { cell: u32, reads_through: u32 },
    StorageUpgradeUnsupported { cell: u32, engine_storage: u32 },
    EnvelopeExceeded { limit: u64, actual: u64 },
    ReplayDuplicate { committed_version: u64 },
    ReplayMismatch,
    ReplayDigestUnbound,
    ReadTokenRejected,
    IfcClearanceDenied,
    ClaimAlreadyConsumed,
    ClaimMissing,
    ClaimAlreadyProduced,
    ClaimPinnedElsewhere,
    StaleGeneration { request: u64, active: u64 },
    VersionConflict { expected: u64, current: u64 },
    VersionOverflow,
}

#[doc = r"```compile_fail,E0451
use norn_kernel::pipeline_compose_core::{ComposedCommitReceipt, StorageAdmission};
fn forge() -> ComposedCommitReceipt {
    ComposedCommitReceipt {
        storage_admission: StorageAdmission::Current,
        committed_version: 2,
        cleared_markings: 1,
        active_generation: 1,
        dispatch_attempt: 1,
        next_backoff_ms: 100,
        claim_fence_version: 1,
    }
}
```"]
#[doc = r"```compile_fail,E0616
use norn_kernel::pipeline_compose_core::ComposedCommitReceipt;
fn tamper(mut receipt: ComposedCommitReceipt) {
    receipt.committed_version = 99;
}
```"]
#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ComposedCommitReceipt {
    storage_admission: StorageAdmission,
    committed_version: u64,
    cleared_markings: u64,
    active_generation: u64,
    dispatch_attempt: u32,
    next_backoff_ms: u64,
    claim_fence_version: u64,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl ComposedCommitReceipt {
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.storage_admission_spec()))]
    pub const fn storage_admission(&self) -> StorageAdmission {
        self.storage_admission
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.committed_version_spec()))]
    pub const fn committed_version(&self) -> u64 {
        self.committed_version
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.cleared_markings_spec()))]
    pub const fn cleared_markings(&self) -> u64 {
        self.cleared_markings
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.active_generation_spec()))]
    pub const fn active_generation(&self) -> u64 {
        self.active_generation
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.dispatch_attempt_spec()))]
    pub const fn dispatch_attempt(&self) -> u32 {
        self.dispatch_attempt
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.next_backoff_ms_spec()))]
    pub const fn next_backoff_ms(&self) -> u64 {
        self.next_backoff_ms
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.claim_fence_version_spec()))]
    pub const fn claim_fence_version(&self) -> u64 {
        self.claim_fence_version
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    impl ComposedCommitReceipt {
        pub closed spec fn storage_admission_spec(self) -> StorageAdmission {
            self.storage_admission
        }

        pub closed spec fn committed_version_spec(self) -> u64 {
            self.committed_version
        }

        pub closed spec fn cleared_markings_spec(self) -> u64 {
            self.cleared_markings
        }

        pub closed spec fn active_generation_spec(self) -> u64 {
            self.active_generation
        }

        pub closed spec fn dispatch_attempt_spec(self) -> u32 {
            self.dispatch_attempt
        }

        pub closed spec fn next_backoff_ms_spec(self) -> u64 {
            self.next_backoff_ms
        }

        pub closed spec fn claim_fence_version_spec(self) -> u64 {
            self.claim_fence_version
        }
    }

    spec fn spec_engine_window(window: StorageWindow) -> limits_core::EngineWindow {
        limits_core::EngineWindow {
            storage: window.storage,
            reads_through: window.reads_through,
            upgrades_from: window.upgrades_from,
        }
    }

    spec fn spec_map_admission(admission: limits_core::ReleaseAdmission) -> StorageAdmission {
        match admission {
            limits_core::ReleaseAdmission::Fresh => StorageAdmission::Fresh,
            limits_core::ReleaseAdmission::Current => StorageAdmission::Current,
            limits_core::ReleaseAdmission::Upgrade { from } => StorageAdmission::Upgrade { from },
        }
    }

    spec fn spec_map_storage_refusal(refusal: StorageStageRefusal) -> ComposedCommitRefusal {
        match refusal {
            StorageStageRefusal::Release(limits_core::ReleaseRejection::InvalidEngineWindow) => {
                ComposedCommitRefusal::InvalidEngineWindow
            }
            StorageStageRefusal::Release(limits_core::ReleaseRejection::UnknownVersion) => {
                ComposedCommitRefusal::UnknownStorageVersion
            }
            StorageStageRefusal::Release(limits_core::ReleaseRejection::Downgrade {
                cell,
                reads_through,
            }) => ComposedCommitRefusal::StorageDowngrade { cell, reads_through },
            StorageStageRefusal::Release(limits_core::ReleaseRejection::UpgradeUnsupported {
                cell,
                engine_storage,
            }) => ComposedCommitRefusal::StorageUpgradeUnsupported { cell, engine_storage },
            StorageStageRefusal::Envelope(limits_core::EnvelopeBoundRefusal { limit, actual }) => {
                ComposedCommitRefusal::EnvelopeExceeded { limit, actual }
            }
        }
    }

    spec fn spec_delta(delta: ReplayDeltaShape) -> v2_replay_core::ClaimDeltaShape {
        v2_replay_core::ClaimDeltaShape {
            consume: delta.consume,
            produce: delta.produce,
            pin: delta.pin,
        }
    }

    spec fn spec_claim_digest<'a>(digest: ReplayClaimDigest<'a>) -> v2_replay_core::ClaimDigest<'a> {
        match digest {
            ReplayClaimDigest::Unclaimed => v2_replay_core::ClaimDigest::Unclaimed,
            ReplayClaimDigest::Digest(d) => v2_replay_core::ClaimDigest::Digest(d),
        }
    }

    spec fn spec_computed_digest<'a>(
        digest: ReplayComputedDigest<'a>,
    ) -> v2_replay_core::ComputedDigest<'a> {
        match digest {
            ReplayComputedDigest::Unavailable => v2_replay_core::ComputedDigest::Unavailable,
            ReplayComputedDigest::Digest(d) => v2_replay_core::ComputedDigest::Digest(d),
        }
    }

    spec fn spec_trace<'a>(trace: Option<ReplayTrace<'a>>) -> Option<v2_replay_core::TraceIdentity<'a>> {
        match trace {
            None => None,
            Some(t) => Some(v2_replay_core::TraceIdentity {
                trace_id: t.trace_id,
                intent_ref: t.intent_ref,
                session_digest: t.session_digest,
            }),
        }
    }

    spec fn spec_call<'a>(call: ReplayCall<'a>) -> v2_replay_core::CallIdentity<'a> {
        v2_replay_core::CallIdentity {
            action_id: call.action_id,
            object_type: call.object_type,
            object_key: call.object_key,
            actor: call.actor,
            rule_binding: call.rule_binding,
            trace: spec_trace(call.trace),
            claim_binding: spec_claim_digest(call.claim_binding),
        }
    }

    spec fn spec_authorized_call<'a>(
        call: ReplayAuthorizedCall<'a>,
    ) -> v2_replay_core::AuthorizedCall<'a> {
        v2_replay_core::AuthorizedCall {
            identity: spec_call(call.identity),
            slot: call.slot,
            turn: call.turn,
            artifact: call.artifact,
            version: call.version,
        }
    }

    spec fn spec_stored_call<'a>(
        stored: ReplayStoredRecord<'a>,
        submitted_payload: &'a str,
    ) -> v2_replay_core::StoredCall<'a, u64> {
        match stored {
            ReplayStoredRecord::Empty => v2_replay_core::StoredCall::Empty,
            ReplayStoredRecord::Present {
                committed_version,
                identity,
                stored_payload,
            } => v2_replay_core::StoredCall::Present {
                record: committed_version,
                identity: spec_call(identity),
                payloads: (stored_payload, submitted_payload),
            },
        }
    }

    spec fn spec_map_replay_refusal(refusal: ReplayStageRefusal) -> ComposedCommitRefusal {
        match refusal {
            ReplayStageRefusal::Duplicate { committed_version } => {
                ComposedCommitRefusal::ReplayDuplicate { committed_version }
            }
            ReplayStageRefusal::Mismatch => ComposedCommitRefusal::ReplayMismatch,
            ReplayStageRefusal::DigestUnbound => ComposedCommitRefusal::ReplayDigestUnbound,
        }
    }

    spec fn spec_context(context: ReadContext) -> read_token_check::ContextMatch {
        match context {
            ReadContext::Matched => read_token_check::ContextMatch::Matched,
            ReadContext::Mismatch => read_token_check::ContextMatch::Mismatch,
        }
    }

    spec fn spec_fidelity(fidelity: ReadFidelity) -> read_token_check::SnapshotFidelity {
        match fidelity {
            ReadFidelity::ExactComplete => read_token_check::SnapshotFidelity::ExactComplete,
            ReadFidelity::Degraded => read_token_check::SnapshotFidelity::Degraded,
        }
    }

    spec fn spec_requirement(
        requirement: ReadRequirement,
    ) -> read_token_check::ReadRequirementKind {
        match requirement {
            ReadRequirement::Any => read_token_check::ReadRequirementKind::Any,
            ReadRequirement::Exact => read_token_check::ReadRequirementKind::Exact,
        }
    }

    spec fn spec_edge_mask(mask: ClearanceMask) -> ifc_core::EdgeMarkingsMask {
        match mask {
            ClearanceMask::Known(bits) => ifc_core::EdgeMarkingsMask::Known(bits),
            ClearanceMask::Unavailable => ifc_core::EdgeMarkingsMask::Unavailable,
        }
    }

    spec fn spec_map_ifc_refusal(refusal: IfcStageRefusal) -> ComposedCommitRefusal {
        match refusal {
            IfcStageRefusal::ReadTokenRejected => ComposedCommitRefusal::ReadTokenRejected,
            IfcStageRefusal::ClearanceDenied => ComposedCommitRefusal::IfcClearanceDenied,
        }
    }

    spec fn spec_claim_mode(mode: ClaimKeyMode) -> v2_claims_core::KeyMode {
        match mode {
            ClaimKeyMode::Consume => v2_claims_core::KeyMode::Consume,
            ClaimKeyMode::Produce => v2_claims_core::KeyMode::Produce,
            ClaimKeyMode::Pin => v2_claims_core::KeyMode::Pin,
        }
    }

    spec fn spec_claim_state(state: ClaimKeyState) -> v2_claims_core::KeyState {
        match state {
            ClaimKeyState::Absent => v2_claims_core::KeyState::Absent,
            ClaimKeyState::Live => v2_claims_core::KeyState::Live,
            ClaimKeyState::Pinned => v2_claims_core::KeyState::Pinned,
            ClaimKeyState::Consumed => v2_claims_core::KeyState::Consumed,
        }
    }

    spec fn spec_map_claim_refusal(refusal: v2_claims_core::KeyRefusal) -> ComposedCommitRefusal {
        match refusal {
            v2_claims_core::KeyRefusal::AlreadyConsumed => {
                ComposedCommitRefusal::ClaimAlreadyConsumed
            }
            v2_claims_core::KeyRefusal::Missing => ComposedCommitRefusal::ClaimMissing,
            v2_claims_core::KeyRefusal::AlreadyProduced => {
                ComposedCommitRefusal::ClaimAlreadyProduced
            }
            v2_claims_core::KeyRefusal::PinnedElsewhere => {
                ComposedCommitRefusal::ClaimPinnedElsewhere
            }
        }
    }

    spec fn spec_map_version_refusal(refusal: VersionStageRefusal) -> ComposedCommitRefusal {
        match refusal {
            VersionStageRefusal::StaleGeneration { request, active } => {
                ComposedCommitRefusal::StaleGeneration { request, active }
            }
            VersionStageRefusal::Conflict { expected, current } => {
                ComposedCommitRefusal::VersionConflict { expected, current }
            }
            VersionStageRefusal::Overflow => ComposedCommitRefusal::VersionOverflow,
        }
    }

    pub open spec fn mask_subset(sub: u64, sup: u64) -> bool {
        (sub & !sup) == 0u64
    }

    pub open spec fn read_token_spec(
        context: ReadContext,
        fidelity: ReadFidelity,
        requirement: ReadRequirement,
    ) -> bool {
        context == ReadContext::Matched
            && (requirement == ReadRequirement::Any || fidelity == ReadFidelity::ExactComplete)
    }

    spec fn publication_sources_current_spec<'a>(
        sources: Seq<(&'a str, u64)>,
        live: Seq<u64>,
    ) -> bool {
        sources.len() == live.len()
            && forall |i: int| 0 <= i < sources.len() ==> #[trigger] live[i] == sources[i].1
    }

    spec fn expected_retry_attempt(
        incarnation: u64,
        previous: Option<(u64, u32)>,
    ) -> u32 {
        match previous {
            None => 1u32,
            Some((generation, count)) => {
                if generation != incarnation {
                    1u32
                } else if count == u32::MAX {
                    u32::MAX
                } else {
                    (count as int + 1) as u32
                }
            }
        }
    }

    spec fn expected_double_backoff(delay: u64, cap: u64) -> u64 {
        if (delay as int + delay as int) < (cap as int) {
            (delay as int + delay as int) as u64
        } else {
            cap
        }
    }

    spec fn storage_stage_spec<'a>(
        input: ComposedCommitInput<'a>,
    ) -> Result<StorageAdmission, StorageStageRefusal> {
        match limits_core::storage_order_spec(input.cell_storage, spec_engine_window(input.engine))
        {
            Err(rejection) => Err(StorageStageRefusal::Release(rejection)),
            Ok(admission) => {
                if limits_core::envelope_bound_admits(
                    input.max_output_bytes,
                    input.serialized_bytes,
                ) {
                    Ok(spec_map_admission(admission))
                } else {
                    Err(StorageStageRefusal::Envelope(limits_core::EnvelopeBoundRefusal {
                        limit: input.max_output_bytes,
                        actual: input.serialized_bytes,
                    }))
                }
            }
        }
    }

    spec fn replay_stage_spec<'a>(input: ComposedCommitInput<'a>) -> Option<ReplayStageRefusal> {
        match v2_replay_core::decide_replay_spec(
            spec_call(input.submitted_call.identity),
            spec_computed_digest(input.computed_digest),
            spec_delta(input.claim_delta),
            spec_stored_call(input.stored_replay, input.submitted_payload),
        ) {
            v2_replay_core::V2ReplayDecision::Replayed(committed_version) => {
                Some(ReplayStageRefusal::Duplicate { committed_version })
            }
            v2_replay_core::V2ReplayDecision::ReplayMismatch => Some(ReplayStageRefusal::Mismatch),
            v2_replay_core::V2ReplayDecision::DeltaDigestUnbound => {
                Some(ReplayStageRefusal::DigestUnbound)
            }
            v2_replay_core::V2ReplayDecision::Fresh => {
                if v2_replay_core::authorized_call_matches(
                    spec_authorized_call(input.approved_call),
                    spec_authorized_call(input.submitted_call),
                    (input.approved_input, input.submitted_payload),
                ) {
                    None
                } else {
                    Some(ReplayStageRefusal::Mismatch)
                }
            }
        }
    }

    spec fn ifc_stage_spec<'a>(input: ComposedCommitInput<'a>) -> Result<u64, IfcStageRefusal> {
        if !read_token_spec(input.read_context, input.read_fidelity, input.read_requirement) {
            Err(IfcStageRefusal::ReadTokenRejected)
        } else if !ifc_core::expected_link_edge_visible(
            input.actor_clearance,
            spec_edge_mask(input.edge_markings),
            input.endpoints_visibility == EndpointsVisibility::Visible,
        ) {
            Err(IfcStageRefusal::ClearanceDenied)
        } else {
            match input.edge_markings {
                ClearanceMask::Known(bits) => Ok(ifc_core::expected_create_only_cleared(
                    bits,
                    input.created_schema_markings,
                    input.actor_clearance,
                )),
                ClearanceMask::Unavailable => Err(IfcStageRefusal::ClearanceDenied),
            }
        }
    }

    spec fn claims_stage_spec<'a>(
        input: ComposedCommitInput<'a>,
    ) -> Result<u64, v2_claims_core::KeyRefusal> {
        let primary = spec_claim_mode(input.claim_mode);
        match input.aliased_claim_mode {
            Some(other) => match v2_claims_core::expected_alias(primary, spec_claim_mode(other)) {
                Some(conflict) => Err(conflict),
                None => v2_claims_core::expected_decide(
                    primary,
                    spec_claim_state(input.claim_state),
                    input.claim_version,
                ),
            },
            None => v2_claims_core::expected_decide(
                primary,
                spec_claim_state(input.claim_state),
                input.claim_version,
            ),
        }
    }

    spec fn versions_after_staged_spec<'a>(
        input: ComposedCommitInput<'a>,
    ) -> Result<u64, VersionStageRefusal> {
        if input.current_version != input.expected_version {
            Err(VersionStageRefusal::Conflict {
                expected: input.expected_version,
                current: input.current_version,
            })
        } else if !publication_sources_current_spec(
            input.publication_sources@,
            input.live_source_versions@,
        ) {
            Err(VersionStageRefusal::Conflict {
                expected: input.expected_version,
                current: input.current_version,
            })
        } else if input.current_version == u64::MAX {
            Err(VersionStageRefusal::Overflow)
        } else {
            Ok((input.current_version as int + 1) as u64)
        }
    }

    spec fn versions_stage_spec<'a>(
        input: ComposedCommitInput<'a>,
    ) -> Result<u64, VersionStageRefusal> {
        if input.active_generation == 0u64 || input.request_generation != input.active_generation {
            Err(VersionStageRefusal::StaleGeneration {
                request: input.request_generation,
                active: input.active_generation,
            })
        } else {
            match input.staged_source_version {
                Some(staged) => {
                    if staged != input.expected_version {
                        Err(VersionStageRefusal::Conflict {
                            expected: input.expected_version,
                            current: staged,
                        })
                    } else {
                        versions_after_staged_spec(input)
                    }
                }
                None => versions_after_staged_spec(input),
            }
        }
    }

    pub closed spec fn all_stages_admit_spec<'a>(input: ComposedCommitInput<'a>) -> bool {
        limits_core::storage_order_spec(input.cell_storage, spec_engine_window(input.engine)) is Ok
            && limits_core::envelope_bound_admits(input.max_output_bytes, input.serialized_bytes)
            && v2_replay_core::decide_replay_spec(
                spec_call(input.submitted_call.identity),
                spec_computed_digest(input.computed_digest),
                spec_delta(input.claim_delta),
                spec_stored_call(input.stored_replay, input.submitted_payload),
            ) == v2_replay_core::V2ReplayDecision::<u64>::Fresh
            && v2_replay_core::authorized_call_matches(
                spec_authorized_call(input.approved_call),
                spec_authorized_call(input.submitted_call),
                (input.approved_input, input.submitted_payload),
            )
            && read_token_spec(input.read_context, input.read_fidelity, input.read_requirement)
            && ifc_core::expected_link_edge_visible(
                input.actor_clearance,
                spec_edge_mask(input.edge_markings),
                input.endpoints_visibility == EndpointsVisibility::Visible,
            )
            && (claims_stage_spec(input) is Ok)
            && input.active_generation > 0u64
            && input.request_generation == input.active_generation
            && (input.staged_source_version is None
                || input.staged_source_version == Some(input.expected_version))
            && commit_versions::observation::<u64, ()>(
                0u64,
                input.expected_version,
                Ok(input.current_version),
                Ok(None),
            )
            && input.current_version < u64::MAX
            && publication_sources_current_spec(
                input.publication_sources@,
                input.live_source_versions@,
            )
    }

    pub closed spec fn decide_composed_commit_spec<'a>(
        input: ComposedCommitInput<'a>,
    ) -> Result<ComposedCommitReceipt, ComposedCommitRefusal> {
        match storage_stage_spec(input) {
            Err(r) => Err(spec_map_storage_refusal(r)),
            Ok(storage_admission) => match replay_stage_spec(input) {
                Some(r) => Err(spec_map_replay_refusal(r)),
                None => match ifc_stage_spec(input) {
                    Err(r) => Err(spec_map_ifc_refusal(r)),
                    Ok(cleared_markings) => match claims_stage_spec(input) {
                        Err(r) => Err(spec_map_claim_refusal(r)),
                        Ok(claim_fence_version) => match versions_stage_spec(input) {
                            Err(r) => Err(spec_map_version_refusal(r)),
                            Ok(committed_version) => Ok(ComposedCommitReceipt {
                                storage_admission,
                                committed_version,
                                cleared_markings,
                                active_generation: input.active_generation,
                                dispatch_attempt: expected_retry_attempt(
                                    input.active_generation,
                                    input.previous_dispatch,
                                ),
                                next_backoff_ms: expected_double_backoff(
                                    input.retry_delay_ms,
                                    input.retry_cap_ms,
                                ),
                                claim_fence_version,
                            }),
                        },
                    },
                },
            },
        }
    }

    pub closed spec fn receipt_satisfies_contract<'a>(
        input: ComposedCommitInput<'a>,
        receipt: ComposedCommitReceipt,
    ) -> bool {
        all_stages_admit_spec(input)
            && limits_core::engine_window_valid(spec_engine_window(input.engine))
            && mask_subset(receipt.cleared_markings, input.actor_clearance)
            && mask_subset(receipt.cleared_markings, input.created_schema_markings)
            && receipt.active_generation == input.active_generation
            && receipt.committed_version as int == input.current_version as int + 1
            && receipt.committed_version > input.current_version
            && claims_stage_spec(input) == Ok(receipt.claim_fence_version)
            && receipt.dispatch_attempt
                == expected_retry_attempt(input.active_generation, input.previous_dispatch)
            && receipt.dispatch_attempt >= 1u32
            && receipt.next_backoff_ms
                == expected_double_backoff(input.retry_delay_ms, input.retry_cap_ms)
            && receipt.next_backoff_ms <= input.retry_cap_ms
    }

    spec fn spec_witness_call() -> ReplayCall<'static> {
        ReplayCall {
            action_id: "order.close",
            object_type: "Order",
            object_key: "ord-1",
            actor: "alice",
            rule_binding: None,
            trace: Some(ReplayTrace {
                trace_id: "tr-1",
                intent_ref: None,
                session_digest: None,
            }),
            claim_binding: ReplayClaimDigest::Digest("sha256:abc"),
        }
    }

    proof fn end_to_end_safety<'a>(
        input: ComposedCommitInput<'a>,
        receipt: ComposedCommitReceipt,
    )
        requires
            decide_composed_commit_spec(input) == Ok(receipt),
        ensures
            receipt_satisfies_contract(input, receipt),
            limits_core::engine_window_valid(spec_engine_window(input.engine)),
            limits_core::storage_order_spec(
                input.cell_storage,
                spec_engine_window(input.engine),
            ) is Ok,
            limits_core::envelope_bound_admits(input.max_output_bytes, input.serialized_bytes),
            v2_replay_core::decide_replay_spec(
                spec_call(input.submitted_call.identity),
                spec_computed_digest(input.computed_digest),
                spec_delta(input.claim_delta),
                spec_stored_call(input.stored_replay, input.submitted_payload),
            ) == v2_replay_core::V2ReplayDecision::<u64>::Fresh,
            ifc_core::expected_link_edge_visible(
                input.actor_clearance,
                spec_edge_mask(input.edge_markings),
                input.endpoints_visibility == EndpointsVisibility::Visible,
            ),
            claims_stage_spec(input) == Ok(receipt.claim_fence_version),
            input.active_generation > 0u64,
            input.request_generation == input.active_generation,
            input.current_version == input.expected_version,
            receipt.committed_version > input.current_version,
            publication_sources_current_spec(
                input.publication_sources@,
                input.live_source_versions@,
            ),
            receipt.dispatch_attempt >= 1u32,
            receipt.next_backoff_ms <= input.retry_cap_ms,
    {
        if let ClearanceMask::Known(bits) = input.edge_markings {
            let schema = input.created_schema_markings;
            let clearance = input.actor_clearance;
            assert(
                ((bits & schema & clearance) & !clearance) == 0u64
                    && ((bits & schema & clearance) & !schema) == 0u64
            ) by (bit_vector);
        }
    }

    proof fn exact_completeness<'a>(input: ComposedCommitInput<'a>)
        ensures
            (decide_composed_commit_spec(input) is Ok) <==> all_stages_admit_spec(input),
    {}

    proof fn replay_duplicate_never_bypassed<'a>(
        input: ComposedCommitInput<'a>,
        committed_version: u64,
    )
        requires
            storage_stage_spec(input) is Ok,
            v2_replay_core::decide_replay_spec(
                spec_call(input.submitted_call.identity),
                spec_computed_digest(input.computed_digest),
                spec_delta(input.claim_delta),
                spec_stored_call(input.stored_replay, input.submitted_payload),
            ) == v2_replay_core::V2ReplayDecision::Replayed(committed_version),
        ensures
            decide_composed_commit_spec(input)
                == Err(ComposedCommitRefusal::ReplayDuplicate { committed_version }),
    {}

    proof fn ifc_violation_never_bypassed<'a>(input: ComposedCommitInput<'a>)
        requires
            storage_stage_spec(input) is Ok,
            replay_stage_spec(input) is None,
            read_token_spec(input.read_context, input.read_fidelity, input.read_requirement),
            !ifc_core::expected_link_edge_visible(
                input.actor_clearance,
                spec_edge_mask(input.edge_markings),
                input.endpoints_visibility == EndpointsVisibility::Visible,
            ),
        ensures
            decide_composed_commit_spec(input) == Err(ComposedCommitRefusal::IfcClearanceDenied),
    {}

    proof fn claim_conflict_never_bypassed<'a>(
        input: ComposedCommitInput<'a>,
        conflict: v2_claims_core::KeyRefusal,
    )
        requires
            storage_stage_spec(input) is Ok,
            replay_stage_spec(input) is None,
            ifc_stage_spec(input) is Ok,
            claims_stage_spec(input) == Err(conflict),
        ensures
            decide_composed_commit_spec(input) == Err(spec_map_claim_refusal(conflict)),
    {}

    proof fn stale_version_or_generation_never_bypassed<'a>(input: ComposedCommitInput<'a>)
        requires
            input.active_generation == 0u64
                || input.request_generation != input.active_generation
                || input.current_version != input.expected_version,
        ensures
            decide_composed_commit_spec(input) is Err,
    {}

    proof fn clearance_mask_subset_monotone(
        bits: u64,
        clearance_lo: u64,
        clearance_hi: u64,
    )
        requires
            mask_subset(clearance_lo, clearance_hi),
            mask_subset(bits, clearance_lo),
        ensures
            mask_subset(bits, clearance_hi),
            (bits & clearance_lo) == (bits & clearance_hi),
    {
        assert(
            ((clearance_lo & !clearance_hi) == 0u64 && (bits & !clearance_lo) == 0u64)
                ==> ((bits & !clearance_hi) == 0u64 && (bits & clearance_lo) == (bits & clearance_hi))
        ) by (bit_vector);
    }

    proof fn failover_resets_dispatch_attempt_to_one<'a>(
        input: ComposedCommitInput<'a>,
        prev_gen: u64,
        prev_count: u32,
        receipt: ComposedCommitReceipt,
    )
        requires
            decide_composed_commit_spec(input) == Ok(receipt),
            input.previous_dispatch == Some((prev_gen, prev_count)),
            prev_gen != input.active_generation,
        ensures
            receipt.dispatch_attempt == 1u32,
    {}

    proof fn witness_open_stages_non_vacuous()
        ensures
            (1u64 & !3u64) == 0u64,
            (1u64 & 1u64 & 3u64) == 1u64,
            limits_core::storage_order_spec(
                2u32,
                limits_core::EngineWindow {
                    storage: 2u32,
                    reads_through: 3u32,
                    upgrades_from: 1u32,
                },
            ) == Ok(limits_core::ReleaseAdmission::Current),
            limits_core::envelope_bound_admits(4096u64, 512u64),
            v2_replay_core::decide_replay_spec(
                spec_call(spec_witness_call()),
                v2_replay_core::ComputedDigest::Digest("sha256:abc"),
                v2_replay_core::ClaimDeltaShape { consume: 1usize, produce: 0usize, pin: 0usize },
                v2_replay_core::StoredCall::<u64>::Empty,
            ) == v2_replay_core::V2ReplayDecision::<u64>::Fresh,
            read_token_spec(ReadContext::Matched, ReadFidelity::ExactComplete, ReadRequirement::Exact),
            ifc_core::expected_link_edge_visible(3u64, ifc_core::EdgeMarkingsMask::Known(1u64), true),
            ifc_core::expected_create_only_cleared(1u64, 1u64, 3u64) == 1u64,
            v2_claims_core::expected_decide(
                v2_claims_core::KeyMode::Consume,
                v2_claims_core::KeyState::Live,
                5u64,
            ) == Ok(5u64),
            commit_versions::observation::<u64, ()>(0u64, 5u64, Ok(5u64), Ok(None)),
            expected_retry_attempt(2u64, Some((1u64, 4u32))) == 1u32,
            expected_double_backoff(50u64, 500u64) == 100u64,
    {
        assert((1u64 & !3u64) == 0u64 && (1u64 & 1u64 & 3u64) == 1u64) by (bit_vector);
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_engine_window(window)))]
const fn engine_window(window: StorageWindow) -> limits_core::EngineWindow {
    limits_core::EngineWindow {
        storage: window.storage,
        reads_through: window.reads_through,
        upgrades_from: window.upgrades_from,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_map_admission(admission)))]
const fn map_storage_admission(admission: limits_core::ReleaseAdmission) -> StorageAdmission {
    match admission {
        limits_core::ReleaseAdmission::Fresh => StorageAdmission::Fresh,
        limits_core::ReleaseAdmission::Current => StorageAdmission::Current,
        limits_core::ReleaseAdmission::Upgrade { from } => StorageAdmission::Upgrade { from },
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_map_storage_refusal(refusal)))]
const fn map_storage_refusal(refusal: StorageStageRefusal) -> ComposedCommitRefusal {
    match refusal {
        StorageStageRefusal::Release(limits_core::ReleaseRejection::InvalidEngineWindow) => {
            ComposedCommitRefusal::InvalidEngineWindow
        }
        StorageStageRefusal::Release(limits_core::ReleaseRejection::UnknownVersion) => {
            ComposedCommitRefusal::UnknownStorageVersion
        }
        StorageStageRefusal::Release(limits_core::ReleaseRejection::Downgrade {
            cell,
            reads_through,
        }) => ComposedCommitRefusal::StorageDowngrade {
            cell,
            reads_through,
        },
        StorageStageRefusal::Release(limits_core::ReleaseRejection::UpgradeUnsupported {
            cell,
            engine_storage,
        }) => ComposedCommitRefusal::StorageUpgradeUnsupported {
            cell,
            engine_storage,
        },
        StorageStageRefusal::Envelope(limits_core::EnvelopeBoundRefusal { limit, actual }) => {
            ComposedCommitRefusal::EnvelopeExceeded { limit, actual }
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == storage_stage_spec(*input)))]
const fn check_storage_and_envelope(
    input: &ComposedCommitInput<'_>,
) -> Result<StorageAdmission, StorageStageRefusal> {
    let storage_admission =
        match limits_core::order_engine_storage(input.cell_storage, engine_window(input.engine)) {
            Ok(admission) => map_storage_admission(admission),
            Err(rejection) => return Err(StorageStageRefusal::Release(rejection)),
        };
    if let Err(refused) =
        limits_core::check_envelope_bound(input.max_output_bytes, input.serialized_bytes)
    {
        return Err(StorageStageRefusal::Envelope(refused));
    }
    Ok(storage_admission)
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_delta(delta)))]
const fn to_delta(delta: ReplayDeltaShape) -> v2_replay_core::ClaimDeltaShape {
    v2_replay_core::ClaimDeltaShape {
        consume: delta.consume,
        produce: delta.produce,
        pin: delta.pin,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_claim_digest(digest)))]
const fn to_claim_digest(digest: ReplayClaimDigest<'_>) -> v2_replay_core::ClaimDigest<'_> {
    match digest {
        ReplayClaimDigest::Unclaimed => v2_replay_core::ClaimDigest::Unclaimed,
        ReplayClaimDigest::Digest(d) => v2_replay_core::ClaimDigest::Digest(d),
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_computed_digest(digest)))]
const fn to_computed_digest(
    digest: ReplayComputedDigest<'_>,
) -> v2_replay_core::ComputedDigest<'_> {
    match digest {
        ReplayComputedDigest::Unavailable => v2_replay_core::ComputedDigest::Unavailable,
        ReplayComputedDigest::Digest(d) => v2_replay_core::ComputedDigest::Digest(d),
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_trace(trace)))]
const fn to_trace(trace: Option<ReplayTrace<'_>>) -> Option<v2_replay_core::TraceIdentity<'_>> {
    match trace {
        None => None,
        Some(t) => Some(v2_replay_core::TraceIdentity {
            trace_id: t.trace_id,
            intent_ref: t.intent_ref,
            session_digest: t.session_digest,
        }),
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_call(*call)))]
const fn to_call<'a>(call: &ReplayCall<'a>) -> v2_replay_core::CallIdentity<'a> {
    v2_replay_core::CallIdentity {
        action_id: call.action_id,
        object_type: call.object_type,
        object_key: call.object_key,
        actor: call.actor,
        rule_binding: call.rule_binding,
        trace: to_trace(call.trace),
        claim_binding: to_claim_digest(call.claim_binding),
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_authorized_call(*call)))]
const fn to_authorized_call<'a>(
    call: &ReplayAuthorizedCall<'a>,
) -> v2_replay_core::AuthorizedCall<'a> {
    v2_replay_core::AuthorizedCall {
        identity: to_call(&call.identity),
        slot: call.slot,
        turn: call.turn,
        artifact: call.artifact,
        version: call.version,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_stored_call(*stored, submitted_payload)))]
const fn to_stored_call<'a>(
    stored: &ReplayStoredRecord<'a>,
    submitted_payload: &'a str,
) -> v2_replay_core::StoredCall<'a, u64> {
    match *stored {
        ReplayStoredRecord::Empty => v2_replay_core::StoredCall::Empty,
        ReplayStoredRecord::Present {
            committed_version,
            identity,
            stored_payload,
        } => v2_replay_core::StoredCall::Present {
            record: committed_version,
            identity: to_call(&identity),
            payloads: (stored_payload, submitted_payload),
        },
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_map_replay_refusal(refusal)))]
const fn map_replay_refusal(refusal: ReplayStageRefusal) -> ComposedCommitRefusal {
    match refusal {
        ReplayStageRefusal::Duplicate { committed_version } => {
            ComposedCommitRefusal::ReplayDuplicate { committed_version }
        }
        ReplayStageRefusal::Mismatch => ComposedCommitRefusal::ReplayMismatch,
        ReplayStageRefusal::DigestUnbound => ComposedCommitRefusal::ReplayDigestUnbound,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == replay_stage_spec(*input)))]
fn check_replay_and_auth(input: &ComposedCommitInput<'_>) -> Option<ReplayStageRefusal> {
    let call = to_call(&input.submitted_call.identity);
    let computed = to_computed_digest(input.computed_digest);
    let delta = to_delta(input.claim_delta);
    let stored = to_stored_call(&input.stored_replay, input.submitted_payload);
    match v2_replay_core::decide_v2_replay(&call, computed, delta, stored) {
        v2_replay_core::V2ReplayDecision::Fresh => {}
        v2_replay_core::V2ReplayDecision::Replayed(committed_version) => {
            return Some(ReplayStageRefusal::Duplicate { committed_version });
        }
        v2_replay_core::V2ReplayDecision::ReplayMismatch => {
            return Some(ReplayStageRefusal::Mismatch);
        }
        v2_replay_core::V2ReplayDecision::DeltaDigestUnbound => {
            return Some(ReplayStageRefusal::DigestUnbound);
        }
    }
    let approved = to_authorized_call(&input.approved_call);
    let submitted = to_authorized_call(&input.submitted_call);
    if !v2_replay_core::same_authorized_call(
        &approved,
        &submitted,
        (input.approved_input, input.submitted_payload),
    ) {
        return Some(ReplayStageRefusal::Mismatch);
    }
    None
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_context(context)))]
const fn to_context(context: ReadContext) -> read_token_check::ContextMatch {
    match context {
        ReadContext::Matched => read_token_check::ContextMatch::Matched,
        ReadContext::Mismatch => read_token_check::ContextMatch::Mismatch,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_fidelity(fidelity)))]
const fn to_fidelity(fidelity: ReadFidelity) -> read_token_check::SnapshotFidelity {
    match fidelity {
        ReadFidelity::ExactComplete => read_token_check::SnapshotFidelity::ExactComplete,
        ReadFidelity::Degraded => read_token_check::SnapshotFidelity::Degraded,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_requirement(requirement)))]
const fn to_requirement(requirement: ReadRequirement) -> read_token_check::ReadRequirementKind {
    match requirement {
        ReadRequirement::Any => read_token_check::ReadRequirementKind::Any,
        ReadRequirement::Exact => read_token_check::ReadRequirementKind::Exact,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_edge_mask(mask)))]
const fn to_edge_mask(mask: ClearanceMask) -> ifc_core::EdgeMarkingsMask {
    match mask {
        ClearanceMask::Known(bits) => ifc_core::EdgeMarkingsMask::Known(bits),
        ClearanceMask::Unavailable => ifc_core::EdgeMarkingsMask::Unavailable,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_map_ifc_refusal(refusal)))]
const fn map_ifc_refusal(refusal: IfcStageRefusal) -> ComposedCommitRefusal {
    match refusal {
        IfcStageRefusal::ReadTokenRejected => ComposedCommitRefusal::ReadTokenRejected,
        IfcStageRefusal::ClearanceDenied => ComposedCommitRefusal::IfcClearanceDenied,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == ifc_stage_spec(*input)))]
const fn check_read_and_ifc(input: &ComposedCommitInput<'_>) -> Result<u64, IfcStageRefusal> {
    if !read_token_check::accepts(
        to_context(input.read_context),
        to_fidelity(input.read_fidelity),
        to_requirement(input.read_requirement),
    ) {
        return Err(IfcStageRefusal::ReadTokenRejected);
    }
    let endpoints_visible = matches!(input.endpoints_visibility, EndpointsVisibility::Visible);
    let edge_mask = to_edge_mask(input.edge_markings);
    if !ifc_core::link_edge_visible(input.actor_clearance, edge_mask, endpoints_visible) {
        return Err(IfcStageRefusal::ClearanceDenied);
    }
    let candidate = match input.edge_markings {
        ClearanceMask::Known(bits) => bits,
        ClearanceMask::Unavailable => return Err(IfcStageRefusal::ClearanceDenied),
    };
    let cleared = ifc_core::create_only_cleared_markings(
        candidate,
        input.created_schema_markings,
        input.actor_clearance,
    );
    Ok(cleared)
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_claim_mode(mode)))]
const fn to_claim_mode(mode: ClaimKeyMode) -> v2_claims_core::KeyMode {
    match mode {
        ClaimKeyMode::Consume => v2_claims_core::KeyMode::Consume,
        ClaimKeyMode::Produce => v2_claims_core::KeyMode::Produce,
        ClaimKeyMode::Pin => v2_claims_core::KeyMode::Pin,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_claim_state(state)))]
const fn to_claim_state(state: ClaimKeyState) -> v2_claims_core::KeyState {
    match state {
        ClaimKeyState::Absent => v2_claims_core::KeyState::Absent,
        ClaimKeyState::Live => v2_claims_core::KeyState::Live,
        ClaimKeyState::Pinned => v2_claims_core::KeyState::Pinned,
        ClaimKeyState::Consumed => v2_claims_core::KeyState::Consumed,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_map_claim_refusal(refusal)))]
const fn map_claim_refusal(refusal: v2_claims_core::KeyRefusal) -> ComposedCommitRefusal {
    match refusal {
        v2_claims_core::KeyRefusal::AlreadyConsumed => ComposedCommitRefusal::ClaimAlreadyConsumed,
        v2_claims_core::KeyRefusal::Missing => ComposedCommitRefusal::ClaimMissing,
        v2_claims_core::KeyRefusal::AlreadyProduced => ComposedCommitRefusal::ClaimAlreadyProduced,
        v2_claims_core::KeyRefusal::PinnedElsewhere => ComposedCommitRefusal::ClaimPinnedElsewhere,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == claims_stage_spec(*input)))]
const fn check_claims_stage(
    input: &ComposedCommitInput<'_>,
) -> Result<u64, v2_claims_core::KeyRefusal> {
    let primary_mode = to_claim_mode(input.claim_mode);
    if let Some(other_mode) = input.aliased_claim_mode {
        let alias_check = v2_claims_core::alias(primary_mode, to_claim_mode(other_mode));
        if let Some(conflict) = alias_check {
            return Err(conflict);
        }
    }
    v2_claims_core::decide(
        primary_mode,
        to_claim_state(input.claim_state),
        input.claim_version,
    )
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_map_version_refusal(refusal)))]
const fn map_version_refusal(refusal: VersionStageRefusal) -> ComposedCommitRefusal {
    match refusal {
        VersionStageRefusal::StaleGeneration { request, active } => {
            ComposedCommitRefusal::StaleGeneration { request, active }
        }
        VersionStageRefusal::Conflict { expected, current } => {
            ComposedCommitRefusal::VersionConflict { expected, current }
        }
        VersionStageRefusal::Overflow => ComposedCommitRefusal::VersionOverflow,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == versions_stage_spec(*input)))]
fn check_versions_and_sources(input: &ComposedCommitInput<'_>) -> Result<u64, VersionStageRefusal> {
    if input.active_generation == 0_u64 || input.request_generation != input.active_generation {
        return Err(VersionStageRefusal::StaleGeneration {
            request: input.request_generation,
            active: input.active_generation,
        });
    }
    if let Some(staged) = input.staged_source_version {
        let reusable =
            v2_replay_core::reusable_source_version(input.expected_version, Some(staged));
        if reusable.is_none() {
            return Err(VersionStageRefusal::Conflict {
                expected: input.expected_version,
                current: staged,
            });
        }
    }
    match commit_versions::compare_version::<u64, ()>(
        0_u64,
        input.expected_version,
        Ok(input.current_version),
    ) {
        Ok(None) => {}
        Ok(Some((_, expected, current))) => {
            return Err(VersionStageRefusal::Conflict { expected, current });
        }
        Err(()) => {
            return Err(VersionStageRefusal::Conflict {
                expected: input.expected_version,
                current: input.current_version,
            });
        }
    }
    let pub_check = v2_replay_core::check_publication_sources(
        input.publication_sources,
        input.live_source_versions,
    );
    #[cfg(verus_keep_ghost)]
    proof! {
        v2_replay_core::publication_requires_every_current_source(
            input.publication_sources@,
            input.live_source_versions@,
            pub_check,
        );
    }
    match pub_check {
        v2_replay_core::SourceCheck::Current => {}
        v2_replay_core::SourceCheck::Incomplete | v2_replay_core::SourceCheck::Changed(_, _, _) => {
            return Err(VersionStageRefusal::Conflict {
                expected: input.expected_version,
                current: input.current_version,
            });
        }
    }
    let Some(committed_version) = input.current_version.checked_add(1_u64) else {
        return Err(VersionStageRefusal::Overflow);
    };
    Ok(committed_version)
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == decide_composed_commit_spec(*input),
    (r is Ok) <==> all_stages_admit_spec(*input),
    r matches Ok(receipt) ==> receipt_satisfies_contract(*input, receipt),
))]
pub fn decide_composed_commit(
    input: &ComposedCommitInput<'_>,
) -> Result<ComposedCommitReceipt, ComposedCommitRefusal> {
    let storage_admission = match check_storage_and_envelope(input) {
        Ok(admission) => admission,
        Err(refusal) => return Err(map_storage_refusal(refusal)),
    };
    if let Some(refusal) = check_replay_and_auth(input) {
        return Err(map_replay_refusal(refusal));
    }
    let cleared_markings = match check_read_and_ifc(input) {
        Ok(cleared) => cleared,
        Err(refusal) => return Err(map_ifc_refusal(refusal)),
    };
    let claim_fence_version = match check_claims_stage(input) {
        Ok(version) => version,
        Err(refusal) => return Err(map_claim_refusal(refusal)),
    };
    let committed_version = match check_versions_and_sources(input) {
        Ok(version) => version,
        Err(refusal) => return Err(map_version_refusal(refusal)),
    };
    let dispatch_attempt =
        timer_schedule::retry_attempt(input.active_generation, input.previous_dispatch);
    let next_backoff_ms = timer_schedule::double_backoff(input.retry_delay_ms, input.retry_cap_ms);
    let receipt = ComposedCommitReceipt {
        storage_admission,
        committed_version,
        cleared_markings,
        active_generation: input.active_generation,
        dispatch_attempt,
        next_backoff_ms,
        claim_fence_version,
    };
    #[cfg(verus_keep_ghost)]
    proof! {
        end_to_end_safety(*input, receipt);
    }
    Ok(receipt)
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_witness_call()))]
const fn witness_call() -> ReplayCall<'static> {
    ReplayCall {
        action_id: "order.close",
        object_type: "Order",
        object_key: "ord-1",
        actor: "alice",
        rule_binding: None,
        trace: Some(ReplayTrace {
            trace_id: "tr-1",
            intent_ref: None,
            session_digest: None,
        }),
        claim_binding: ReplayClaimDigest::Digest("sha256:abc"),
    }
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == true))]
pub fn witness_composed_commit_admits() -> bool {
    let call = witness_call();
    let auth = ReplayAuthorizedCall {
        identity: call,
        slot: "slot-1",
        turn: "turn-1",
        artifact: None,
        version: None,
    };
    let sources: [(&str, u64); 1] = [("Order:ord-1", 5_u64)];
    let live: [u64; 1] = [5_u64];
    let input = ComposedCommitInput {
        cell_storage: 2_u32,
        engine: StorageWindow {
            storage: 2_u32,
            reads_through: 3_u32,
            upgrades_from: 1_u32,
        },
        max_output_bytes: 4096_u64,
        serialized_bytes: 512_u64,
        approved_call: auth,
        submitted_call: auth,
        approved_input: "{\"order\":\"ord-1\"}",
        submitted_payload: "{\"order\":\"ord-1\"}",
        computed_digest: ReplayComputedDigest::Digest("sha256:abc"),
        claim_delta: ReplayDeltaShape {
            consume: 1_usize,
            produce: 0_usize,
            pin: 0_usize,
        },
        stored_replay: ReplayStoredRecord::Empty,
        read_context: ReadContext::Matched,
        read_fidelity: ReadFidelity::ExactComplete,
        read_requirement: ReadRequirement::Exact,
        actor_clearance: 3_u64,
        created_schema_markings: 1_u64,
        edge_markings: ClearanceMask::Known(1_u64),
        endpoints_visibility: EndpointsVisibility::Visible,
        claim_mode: ClaimKeyMode::Consume,
        claim_state: ClaimKeyState::Live,
        claim_version: 5_u64,
        aliased_claim_mode: None,
        active_generation: 2_u64,
        request_generation: 2_u64,
        expected_version: 5_u64,
        current_version: 5_u64,
        staged_source_version: Some(5_u64),
        publication_sources: sources.as_slice(),
        live_source_versions: live.as_slice(),
        previous_dispatch: Some((1_u64, 4_u32)),
        retry_delay_ms: 50_u64,
        retry_cap_ms: 500_u64,
    };
    #[cfg(verus_keep_ghost)]
    proof! {
        witness_open_stages_non_vacuous();
        assert(
            input.publication_sources@.len() == 1
                && input.live_source_versions@.len() == 1
                && input.live_source_versions@[0] == input.publication_sources@[0].1
        );
        assert(publication_sources_current_spec(input.publication_sources@, input.live_source_versions@));
    }
    match decide_composed_commit(&input) {
        Ok(receipt) => {
            matches!(receipt.storage_admission(), StorageAdmission::Current)
                && receipt.committed_version() == 6_u64
                && receipt.cleared_markings() == 1_u64
                && receipt.active_generation() == 2_u64
                && receipt.dispatch_attempt() == 1_u32
                && receipt.next_backoff_ms() == 100_u64
                && receipt.claim_fence_version() == 5_u64
        }
        Err(_) => false,
    }
}
