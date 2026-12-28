#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]

#[path = "../../crates/norn-ir/src/artifact_governance.rs"]
mod artifact_governance;
#[path = "../../crates/norn-ir/src/v2/integrity.rs"]
mod integrity;
#[path = "../../crates/norn-kernel/src/limits_core.rs"]
mod limits_core;

use artifact_governance::{
    ArtifactKind, ArtifactLifecycle, authority_bearing, direct_artifact_write_allowed,
    expected_direct_write, grants_runtime_authority,
};
use integrity::{
    IntegrityLevel, expected_flows_to, expected_join, integrity_flows_to, integrity_join,
};
use limits_core::{
    ActiveSourceEnvironment, Digest256, EngineWindow, ReleaseAdmission, SourceReceiptClaim,
    check_source_evidence_compatibility, digest_nonzero, engine_window_valid,
    source_evidence_compatible_spec, storage_order_spec,
};
use vstd::prelude::*;

#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum WriteChannel {
    Direct,
    Governed,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct SourceBundleHandoff<'a> {
    active: ActiveSourceEnvironment<'a>,
    receipt: SourceReceiptClaim<'a>,
    kind: ArtifactKind,
    lifecycle: ArtifactLifecycle,
    dependency_integrity: IntegrityLevel,
    bundle_integrity: IntegrityLevel,
    channel: WriteChannel,
}

verus! {
    spec fn receipt_agrees_with_active(
        active: ActiveSourceEnvironment,
        receipt: SourceReceiptClaim,
    ) -> bool {
        &&& active.engine.upgrades_from > 0_u32
        &&& active.engine.upgrades_from <= active.engine.storage
        &&& active.engine.storage <= active.engine.reads_through
        &&& active.min_evidence_engine >= active.engine.upgrades_from
        &&& active.min_evidence_engine <= active.engine.reads_through
        &&& receipt.engine_storage >= active.min_evidence_engine
        &&& receipt.engine_storage <= active.engine.reads_through
        &&& active.schema_version > 0_u32
        &&& receipt.schema_version == active.schema_version
        &&& active.lock_format@ == "norn-pack-lock/2"@
        &&& receipt.lock_format@ == "norn-pack-lock/2"@
        &&& digest_nonzero(active.dependency_digest)
        &&& digest_nonzero(active.artifact_set_digest)
        &&& digest_nonzero(active.limit_profile_digest)
        &&& receipt.dependency_digest == active.dependency_digest
        &&& receipt.artifact_set_digest == active.artifact_set_digest
        &&& receipt.limit_profile_digest == active.limit_profile_digest
    }

    spec fn source_integrity_trusted(
        dependency: IntegrityLevel,
        bundle: IntegrityLevel,
    ) -> bool {
        dependency == IntegrityLevel::Trusted && bundle == IntegrityLevel::Trusted
    }

    spec fn channel_permitted(
        channel: WriteChannel,
        kind: ArtifactKind,
        lifecycle: ArtifactLifecycle,
    ) -> bool {
        match channel {
            WriteChannel::Governed => true,
            WriteChannel::Direct => {
                kind == ArtifactKind::SourceSchema
                    || (lifecycle != ArtifactLifecycle::Approved
                        && lifecycle != ArtifactLifecycle::Active)
            }
        }
    }

    spec fn bundle_parts_admitted(
        active: ActiveSourceEnvironment,
        receipt: SourceReceiptClaim,
        kind: ArtifactKind,
        lifecycle: ArtifactLifecycle,
        dependency_integrity: IntegrityLevel,
        bundle_integrity: IntegrityLevel,
        channel: WriteChannel,
    ) -> bool {
        receipt_agrees_with_active(active, receipt)
            && source_integrity_trusted(dependency_integrity, bundle_integrity)
            && channel_permitted(channel, kind, lifecycle)
    }

    spec fn handoff_admitted(req: SourceBundleHandoff) -> bool {
        bundle_parts_admitted(
            req.active,
            req.receipt,
            req.kind,
            req.lifecycle,
            req.dependency_integrity,
            req.bundle_integrity,
            req.channel,
        )
    }

    spec fn upgraded_handoff<'a>(
        prior: SourceBundleHandoff<'a>,
        upgraded_active: ActiveSourceEnvironment<'a>,
    ) -> SourceBundleHandoff<'a> {
        SourceBundleHandoff {
            active: upgraded_active,
            receipt: prior.receipt,
            kind: prior.kind,
            lifecycle: prior.lifecycle,
            dependency_integrity: prior.dependency_integrity,
            bundle_integrity: prior.bundle_integrity,
            channel: prior.channel,
        }
    }

    spec fn incompatible_upgrade(
        prior: ActiveSourceEnvironment,
        upgraded: ActiveSourceEnvironment,
        receipt: SourceReceiptClaim,
    ) -> bool {
        upgraded.min_evidence_engine > receipt.engine_storage
            || upgraded.engine.upgrades_from > receipt.engine_storage
            || upgraded.engine.reads_through < receipt.engine_storage
            || upgraded.schema_version != prior.schema_version
            || upgraded.lock_format@ != prior.lock_format@
            || upgraded.dependency_digest != prior.dependency_digest
            || upgraded.artifact_set_digest != prior.artifact_set_digest
            || upgraded.limit_profile_digest != prior.limit_profile_digest
    }

    #[verifier::verify]
    proof fn independent_specs_agree(
        active: ActiveSourceEnvironment,
        receipt: SourceReceiptClaim,
        kind: ArtifactKind,
        lifecycle: ArtifactLifecycle,
        dependency_integrity: IntegrityLevel,
        bundle_integrity: IntegrityLevel,
        channel: WriteChannel,
    )
        ensures
            receipt_agrees_with_active(active, receipt)
                == source_evidence_compatible_spec(active, receipt),
            source_integrity_trusted(dependency_integrity, bundle_integrity)
                == expected_flows_to(
                    expected_join(dependency_integrity, bundle_integrity),
                    IntegrityLevel::Trusted,
                ),
            match channel {
                WriteChannel::Governed => channel_permitted(channel, kind, lifecycle),
                WriteChannel::Direct => channel_permitted(channel, kind, lifecycle)
                    == expected_direct_write(kind, lifecycle),
            },
    {
    }

    #[verifier::verify]
    fn admit_source_parts(
        active: &ActiveSourceEnvironment<'_>,
        receipt: &SourceReceiptClaim<'_>,
        kind: &ArtifactKind,
        lifecycle: &ArtifactLifecycle,
        dependency_integrity: IntegrityLevel,
        bundle_integrity: IntegrityLevel,
        channel: WriteChannel,
    ) -> (result: Option<ReleaseAdmission>)
        ensures
            result.is_some() == bundle_parts_admitted(
                *active,
                *receipt,
                *kind,
                *lifecycle,
                dependency_integrity,
                bundle_integrity,
                channel,
            ),
            result matches Some(admission) ==> Ok(admission)
                == storage_order_spec(receipt.engine_storage, active.engine),
            (channel == WriteChannel::Direct
                && authority_bearing(*kind)
                && grants_runtime_authority(*lifecycle)) ==> result is None,
            (dependency_integrity == IntegrityLevel::Untrusted
                || bundle_integrity == IntegrityLevel::Untrusted) ==> result is None,
    {
        proof {
            independent_specs_agree(
                *active,
                *receipt,
                *kind,
                *lifecycle,
                dependency_integrity,
                bundle_integrity,
                channel,
            );
        }
        let admission = match check_source_evidence_compatibility(active, receipt) {
            Ok(admission) => admission,
            Err(_) => return None,
        };
        let joined = integrity_join(dependency_integrity, bundle_integrity);
        if !integrity_flows_to(joined, IntegrityLevel::Trusted) {
            return None;
        }
        match channel {
            WriteChannel::Governed => {}
            WriteChannel::Direct => {
                if !direct_artifact_write_allowed(kind, lifecycle) {
                    return None;
                }
            }
        }
        Some(admission)
    }

    #[verifier::verify]
    fn admit_source_bundle(req: &SourceBundleHandoff<'_>) -> (result: Option<ReleaseAdmission>)
        ensures
            result.is_some() == handoff_admitted(*req),
            result matches Some(admission) ==> Ok(admission)
                == storage_order_spec(req.receipt.engine_storage, req.active.engine),
            (req.channel == WriteChannel::Direct
                && authority_bearing(req.kind)
                && grants_runtime_authority(req.lifecycle)) ==> result is None,
            (req.dependency_integrity == IntegrityLevel::Untrusted
                || req.bundle_integrity == IntegrityLevel::Untrusted) ==> result is None,
    {
        admit_source_parts(
            &req.active,
            &req.receipt,
            &req.kind,
            &req.lifecycle,
            req.dependency_integrity,
            req.bundle_integrity,
            req.channel,
        )
    }

    #[verifier::verify]
    fn revalidate_source_bundle_after_upgrade<'a>(
        prior: &SourceBundleHandoff<'a>,
        upgraded_active: &ActiveSourceEnvironment<'a>,
    ) -> (result: Option<ReleaseAdmission>)
        ensures
            result.is_some() == (handoff_admitted(*prior)
                && handoff_admitted(upgraded_handoff(*prior, *upgraded_active))),
            incompatible_upgrade(prior.active, *upgraded_active, prior.receipt) ==> result is None,
            result matches Some(admission) ==> Ok(admission)
                == storage_order_spec(prior.receipt.engine_storage, upgraded_active.engine),
    {
        let prior_admission = match admit_source_bundle(prior) {
            Some(admission) => admission,
            None => return None,
        };
        let _ = prior_admission;
        admit_source_parts(
            upgraded_active,
            &prior.receipt,
            &prior.kind,
            &prior.lifecycle,
            prior.dependency_integrity,
            prior.bundle_integrity,
            prior.channel,
        )
    }

    #[verifier::verify]
    proof fn upgrade_invalidates_incompatible_source_handoff(
        prior: SourceBundleHandoff,
        upgraded_active: ActiveSourceEnvironment,
    )
        requires
            handoff_admitted(prior),
            incompatible_upgrade(prior.active, upgraded_active, prior.receipt),
        ensures
            !handoff_admitted(upgraded_handoff(prior, upgraded_active)),
    {
    }

    #[verifier::verify]
    proof fn authority_bearing_direct_write_never_admitted(req: SourceBundleHandoff)
        requires
            req.channel == WriteChannel::Direct,
            authority_bearing(req.kind),
            grants_runtime_authority(req.lifecycle),
        ensures
            !handoff_admitted(req),
    {
    }

    #[verifier::verify]
    proof fn untrusted_source_or_dependency_never_admitted(req: SourceBundleHandoff)
        requires
            req.dependency_integrity == IntegrityLevel::Untrusted
                || req.bundle_integrity == IntegrityLevel::Untrusted,
        ensures
            !handoff_admitted(req),
    {
    }

    spec fn sample_digest(seed: u64) -> Digest256 {
        Digest256 {
            words: (seed, seed, seed, seed),
        }
    }

    spec fn sample_window(storage: u32, reads_through: u32, upgrades_from: u32) -> EngineWindow {
        EngineWindow {
            storage,
            reads_through,
            upgrades_from,
        }
    }

    #[verifier::verify]
    proof fn witness_direct_source_schema_v14(lock_format: &str)
        requires
            lock_format@ == "norn-pack-lock/2"@,
        ensures
            ({
                let active = ActiveSourceEnvironment {
                    engine: sample_window(14_u32, 18_u32, 14_u32),
                    min_evidence_engine: 14_u32,
                    schema_version: 2_u32,
                    lock_format,
                    dependency_digest: sample_digest(1_u64),
                    artifact_set_digest: sample_digest(2_u64),
                    limit_profile_digest: sample_digest(3_u64),
                };
                let receipt = SourceReceiptClaim {
                    engine_storage: 14_u32,
                    schema_version: 2_u32,
                    lock_format,
                    dependency_digest: sample_digest(1_u64),
                    artifact_set_digest: sample_digest(2_u64),
                    limit_profile_digest: sample_digest(3_u64),
                };
                let req = SourceBundleHandoff {
                    active,
                    receipt,
                    kind: ArtifactKind::SourceSchema,
                    lifecycle: ArtifactLifecycle::Active,
                    dependency_integrity: IntegrityLevel::Trusted,
                    bundle_integrity: IntegrityLevel::Trusted,
                    channel: WriteChannel::Direct,
                };
                &&& engine_window_valid(active.engine)
                &&& handoff_admitted(req)
                &&& storage_order_spec(receipt.engine_storage, active.engine)
                    == Ok(ReleaseAdmission::Current)
            }),
    {
    }

    #[verifier::verify]
    proof fn witness_governed_active_entity_v14(lock_format: &str)
        requires
            lock_format@ == "norn-pack-lock/2"@,
        ensures
            ({
                let active = ActiveSourceEnvironment {
                    engine: sample_window(14_u32, 18_u32, 14_u32),
                    min_evidence_engine: 14_u32,
                    schema_version: 2_u32,
                    lock_format,
                    dependency_digest: sample_digest(11_u64),
                    artifact_set_digest: sample_digest(22_u64),
                    limit_profile_digest: sample_digest(33_u64),
                };
                let receipt = SourceReceiptClaim {
                    engine_storage: 14_u32,
                    schema_version: 2_u32,
                    lock_format,
                    dependency_digest: sample_digest(11_u64),
                    artifact_set_digest: sample_digest(22_u64),
                    limit_profile_digest: sample_digest(33_u64),
                };
                let governed = SourceBundleHandoff {
                    active,
                    receipt,
                    kind: ArtifactKind::Entity,
                    lifecycle: ArtifactLifecycle::Active,
                    dependency_integrity: IntegrityLevel::Trusted,
                    bundle_integrity: IntegrityLevel::Trusted,
                    channel: WriteChannel::Governed,
                };
                let direct = SourceBundleHandoff {
                    channel: WriteChannel::Direct,
                    ..governed
                };
                &&& handoff_admitted(governed)
                &&& !handoff_admitted(direct)
            }),
    {
    }

    #[verifier::verify]
    proof fn witness_compatible_upgrade_and_invalidation(lock_format: &str)
        requires
            lock_format@ == "norn-pack-lock/2"@,
        ensures
            ({
                let active_v14 = ActiveSourceEnvironment {
                    engine: sample_window(14_u32, 18_u32, 14_u32),
                    min_evidence_engine: 14_u32,
                    schema_version: 2_u32,
                    lock_format,
                    dependency_digest: sample_digest(41_u64),
                    artifact_set_digest: sample_digest(42_u64),
                    limit_profile_digest: sample_digest(43_u64),
                };
                let receipt_v14 = SourceReceiptClaim {
                    engine_storage: 14_u32,
                    schema_version: 2_u32,
                    lock_format,
                    dependency_digest: sample_digest(41_u64),
                    artifact_set_digest: sample_digest(42_u64),
                    limit_profile_digest: sample_digest(43_u64),
                };
                let prior = SourceBundleHandoff {
                    active: active_v14,
                    receipt: receipt_v14,
                    kind: ArtifactKind::Policy,
                    lifecycle: ArtifactLifecycle::Approved,
                    dependency_integrity: IntegrityLevel::Trusted,
                    bundle_integrity: IntegrityLevel::Trusted,
                    channel: WriteChannel::Governed,
                };
                let compatible_v15 = ActiveSourceEnvironment {
                    engine: sample_window(15_u32, 18_u32, 14_u32),
                    min_evidence_engine: 14_u32,
                    ..active_v14
                };
                let breaking_v15 = ActiveSourceEnvironment {
                    engine: sample_window(15_u32, 18_u32, 14_u32),
                    min_evidence_engine: 15_u32,
                    ..active_v14
                };
                let drifted_schema = ActiveSourceEnvironment {
                    schema_version: 3_u32,
                    ..compatible_v15
                };
                &&& handoff_admitted(prior)
                &&& handoff_admitted(upgraded_handoff(prior, compatible_v15))
                &&& storage_order_spec(receipt_v14.engine_storage, compatible_v15.engine)
                    == Ok(ReleaseAdmission::Upgrade { from: 14_u32 })
                &&& !handoff_admitted(upgraded_handoff(prior, breaking_v15))
                &&& !handoff_admitted(upgraded_handoff(prior, drifted_schema))
            }),
    {
    }
}
