use std::fmt;

use norn_checker::{ENGINE_DOWNGRADE, ENGINE_UNKNOWN_VERSION, ENGINE_UPGRADE_UNSUPPORTED};
use norn_core::TurnFuel;
use norn_core::scaled_quotient::{QuotientRefusal, Rounding, rounded_quotient};
use norn_ir::artifact_governance::{ArtifactKind, ArtifactLifecycle, direct_artifact_write_allowed};
use norn_ir::v2::integrity::{IntegrityLevel, integrity_flows_to, integrity_join};
use serde::{Deserialize, Serialize};

use crate::limits_core::{
    ActiveSourceEnvironment, BoundsRejection, Digest256, EngineWindow, EnvelopeBoundRefusal,
    EnvelopeCountCaps, EnvelopeCountKind, EnvelopeCountRefusal, EnvelopeCounts, ExecutionBounds,
    ReleaseAdmission, ReleaseRejection, SliceLimitKind, SliceMeterCore, SliceRefusal,
    SourceEvidenceRejection, SourceReceiptClaim, StoredStamp, admit_execution_bounds,
    check_envelope_bound, check_envelope_counts, check_source_evidence_compatibility,
};

pub use norn_ir::limit_profile::{
    DecideBudget, EnvelopeLimits, HelperLimits, LIMIT_PROFILE_HASH_PROFILE, LimitProfileRef,
    MemoryLimits, NORN_LIMITS_PROFILE_ID, NORN_LIMITS_V1_SHA256, NORN_LIMITS_V1_VERSION,
    ResourceLimitProfile, SliceLimits, TurnBudget, ValueBoundViolation, ValueLimits,
};

pub const ENGINE_STAMP_FORMAT: &str = "norn.cell.engine/1";
pub const PACK_LOCK_FORMAT: &str = "norn-pack-lock/2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressLimit {
    SliceBytes,
    SliceRecords,
    SliceRelationDepth,
    EnvelopeBytes,
}

impl fmt::Display for IngressLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SliceBytes => "slice bytes",
            Self::SliceRecords => "slice records",
            Self::SliceRelationDepth => "slice relation depth",
            Self::EnvelopeBytes => "envelope bytes",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[serde(deny_unknown_fields)]
#[error("{kind} limit exceeded: {actual} > {limit}")]
pub struct IngressLimitExceeded {
    pub kind: IngressLimit,
    pub limit: u64,
    pub actual: u64,
}

pub const fn check_envelope_bytes(
    limits: &EnvelopeLimits,
    serialized_bytes: u64,
) -> Result<(), IngressLimitExceeded> {
    match check_envelope_bound(limits.max_output_bytes, serialized_bytes) {
        Ok(()) => Ok(()),
        Err(EnvelopeBoundRefusal { limit, actual }) => Err(IngressLimitExceeded {
            kind: IngressLimit::EnvelopeBytes,
            limit,
            actual,
        }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceMeter {
    core: SliceMeterCore,
    qualification_ceiling_bytes: u64,
}

impl SliceMeter {
    #[must_use]
    pub const fn new(limits: SliceLimits) -> Self {
        Self {
            core: SliceMeterCore::new(
                limits.max_records,
                limits.max_canonical_bytes,
                limits.max_relation_depth,
            ),
            qualification_ceiling_bytes: limits.qualification_ceiling_bytes,
        }
    }

    #[must_use]
    pub const fn for_profile(profile: &ResourceLimitProfile) -> Self {
        Self::new(profile.slice)
    }

    pub fn admit_record(
        &mut self,
        canonical_bytes: u64,
        relation_depth: u32,
    ) -> Result<(), IngressLimitExceeded> {
        self.core
            .admit_record(canonical_bytes, relation_depth)
            .map_err(slice_refusal)
    }

    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.core.bytes
    }

    #[must_use]
    pub const fn records(&self) -> u32 {
        self.core.records
    }

    #[must_use]
    pub const fn refused(&self) -> Option<IngressLimitExceeded> {
        match self.core.refused {
            Some(refused) => Some(slice_refusal(refused)),
            None => None,
        }
    }
}

const fn slice_refusal(refused: SliceRefusal) -> IngressLimitExceeded {
    IngressLimitExceeded {
        kind: match refused.kind {
            SliceLimitKind::Depth => IngressLimit::SliceRelationDepth,
            SliceLimitKind::Records => IngressLimit::SliceRecords,
            SliceLimitKind::Bytes => IngressLimit::SliceBytes,
        },
        limit: refused.limit,
        actual: refused.actual,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum DigestParseError {
    #[error("digest must be 64 lowercase hexadecimal characters")]
    InvalidHex,
    #[error("digest must be non-zero")]
    ZeroDigest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifiedDigest {
    raw: Digest256,
}

impl VerifiedDigest {
    pub fn parse_hex(hex: &str) -> Result<Self, DigestParseError> {
        let trimmed = hex.strip_prefix("sha256:").unwrap_or(hex);
        if trimmed.len() != 64
            || !trimmed
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(DigestParseError::InvalidHex);
        }
        let w0 = parse_hex_word(trimmed.get(0..16))?;
        let w1 = parse_hex_word(trimmed.get(16..32))?;
        let w2 = parse_hex_word(trimmed.get(32..48))?;
        let w3 = parse_hex_word(trimmed.get(48..64))?;
        if w0 == 0 && w1 == 0 && w2 == 0 && w3 == 0 {
            return Err(DigestParseError::ZeroDigest);
        }
        Ok(Self {
            raw: Digest256 {
                words: (w0, w1, w2, w3),
            },
        })
    }

    #[must_use]
    pub const fn words(self) -> (u64, u64, u64, u64) {
        self.raw.words
    }
}

fn parse_hex_word(slice: Option<&str>) -> Result<u64, DigestParseError> {
    let text = slice.ok_or(DigestParseError::InvalidHex)?;
    u64::from_str_radix(text, 16)
        .ok()
        .ok_or(DigestParseError::InvalidHex)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EngineReleaseWindow {
    pub storage: u32,
    pub reads_through: u32,
    pub upgrades_from: u32,
}

impl EngineReleaseWindow {
    const fn to_core(self) -> EngineWindow {
        EngineWindow {
            storage: self.storage,
            reads_through: self.reads_through,
            upgrades_from: self.upgrades_from,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredReleaseStamp<'a> {
    Fresh,
    Unstamped,
    Stamped { format: &'a str, storage: u32 },
}

impl<'a> StoredReleaseStamp<'a> {
    const fn to_core(self) -> StoredStamp<'a> {
        match self {
            Self::Fresh => StoredStamp::Fresh,
            Self::Unstamped => StoredStamp::Unstamped,
            Self::Stamped { format, storage } => StoredStamp::Stamped { format, storage },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReleaseAdmissionKind {
    Fresh,
    Current,
    Upgrade { from: u32 },
}

const fn map_release_admission(admission: ReleaseAdmission) -> ReleaseAdmissionKind {
    match admission {
        ReleaseAdmission::Fresh => ReleaseAdmissionKind::Fresh,
        ReleaseAdmission::Current => ReleaseAdmissionKind::Current,
        ReleaseAdmission::Upgrade { from } => ReleaseAdmissionKind::Upgrade { from },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ReleaseCompatibilityError {
    #[error("engine release window is invalid")]
    InvalidEngineWindow,
    #[error("stored engine version is unknown or malformed")]
    UnknownVersion,
    #[error("engine downgrade: cell {cell} > reads_through {reads_through}")]
    Downgrade { cell: u32, reads_through: u32 },
    #[error("engine upgrade unsupported: cell {cell} < storage {engine_storage}")]
    UpgradeUnsupported { cell: u32, engine_storage: u32 },
}

impl ReleaseCompatibilityError {
    #[must_use]
    pub const fn diagnostic_code(self) -> &'static str {
        match self {
            Self::InvalidEngineWindow | Self::UnknownVersion => ENGINE_UNKNOWN_VERSION,
            Self::Downgrade { .. } => ENGINE_DOWNGRADE,
            Self::UpgradeUnsupported { .. } => ENGINE_UPGRADE_UNSUPPORTED,
        }
    }
}

const fn map_release_rejection(rejection: ReleaseRejection) -> ReleaseCompatibilityError {
    match rejection {
        ReleaseRejection::InvalidEngineWindow => ReleaseCompatibilityError::InvalidEngineWindow,
        ReleaseRejection::UnknownVersion => ReleaseCompatibilityError::UnknownVersion,
        ReleaseRejection::Downgrade {
            cell,
            reads_through,
        } => ReleaseCompatibilityError::Downgrade {
            cell,
            reads_through,
        },
        ReleaseRejection::UpgradeUnsupported {
            cell,
            engine_storage,
        } => ReleaseCompatibilityError::UpgradeUnsupported {
            cell,
            engine_storage,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEnvironment<'a> {
    pub engine: EngineReleaseWindow,
    pub min_evidence_engine: u32,
    pub schema_version: u32,
    pub lock_format: &'a str,
    pub dependency_digest: VerifiedDigest,
    pub artifact_set_digest: VerifiedDigest,
    pub limit_profile_digest: VerifiedDigest,
}

impl<'a> SourceEnvironment<'a> {
    const fn to_core(&self) -> ActiveSourceEnvironment<'a> {
        ActiveSourceEnvironment {
            engine: self.engine.to_core(),
            min_evidence_engine: self.min_evidence_engine,
            schema_version: self.schema_version,
            lock_format: self.lock_format,
            dependency_digest: self.dependency_digest.raw,
            artifact_set_digest: self.artifact_set_digest.raw,
            limit_profile_digest: self.limit_profile_digest.raw,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReceiptEvidence<'a> {
    pub engine_storage: u32,
    pub schema_version: u32,
    pub lock_format: &'a str,
    pub dependency_digest: VerifiedDigest,
    pub artifact_set_digest: VerifiedDigest,
    pub limit_profile_digest: VerifiedDigest,
}

impl<'a> SourceReceiptEvidence<'a> {
    const fn to_core(&self) -> SourceReceiptClaim<'a> {
        SourceReceiptClaim {
            engine_storage: self.engine_storage,
            schema_version: self.schema_version,
            lock_format: self.lock_format,
            dependency_digest: self.dependency_digest.raw,
            artifact_set_digest: self.artifact_set_digest.raw,
            limit_profile_digest: self.limit_profile_digest.raw,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceEvidenceError {
    #[error("active source environment has an invalid engine window")]
    InvalidEngineWindow,
    #[error("incompatible engine release: {0}")]
    IncompatibleEngine(#[source] ReleaseCompatibilityError),
    #[error("receipt engine {receipt_engine} < upgrade floor {min_evidence_engine}")]
    StaleEngineEvidence {
        receipt_engine: u32,
        min_evidence_engine: u32,
    },
    #[error("schema version drift: active {active} != receipt {receipt}")]
    SchemaVersionDrift { active: u32, receipt: u32 },
    #[error("unsupported pack lock format")]
    UnsupportedLockFormat,
    #[error("dependency digest does not match receipt")]
    DependencyDigestDrift,
    #[error("artifact set digest does not match receipt")]
    ArtifactSetDrift,
    #[error("limit profile digest does not match receipt")]
    LimitProfileDrift,
    #[error("untrusted source or dependency integrity cannot reach trusted admission")]
    UntrustedSourceIntegrity,
    #[error("direct write refused for authority-bearing artifact")]
    DirectWriteRefused {
        kind: ArtifactKind,
        lifecycle: ArtifactLifecycle,
    },
}

const fn map_source_rejection(rejection: SourceEvidenceRejection) -> SourceEvidenceError {
    match rejection {
        SourceEvidenceRejection::InvalidEngineWindow => SourceEvidenceError::InvalidEngineWindow,
        SourceEvidenceRejection::IncompatibleEngine(err) => {
            SourceEvidenceError::IncompatibleEngine(map_release_rejection(err))
        }
        SourceEvidenceRejection::StaleEngineEvidence {
            receipt_engine,
            min_evidence_engine,
        } => SourceEvidenceError::StaleEngineEvidence {
            receipt_engine,
            min_evidence_engine,
        },
        SourceEvidenceRejection::SchemaVersionDrift { active, receipt } => {
            SourceEvidenceError::SchemaVersionDrift { active, receipt }
        }
        SourceEvidenceRejection::UnsupportedLockFormat => {
            SourceEvidenceError::UnsupportedLockFormat
        }
        SourceEvidenceRejection::DependencyDigestDrift => {
            SourceEvidenceError::DependencyDigestDrift
        }
        SourceEvidenceRejection::ArtifactSetDrift => SourceEvidenceError::ArtifactSetDrift,
        SourceEvidenceRejection::LimitProfileDrift => SourceEvidenceError::LimitProfileDrift,
    }
}

#[doc = r"```compile_fail,E0451
use norn_kernel::limits::VerifiedReleaseReceipt;
fn missing<T>() -> T { unreachable!() }
fn forge() -> VerifiedReleaseReceipt {
    VerifiedReleaseReceipt {
        admission: missing(),
        engine_storage: 14,
        schema_version: 1,
        dependency_digest: missing(),
        artifact_set_digest: missing(),
        limit_profile_digest: missing(),
    }
}
```"]
#[doc = r"```compile_fail,E0616
use norn_kernel::limits::VerifiedReleaseReceipt;
fn tamper(mut receipt: VerifiedReleaseReceipt) {
    receipt.schema_version = 99;
}
```"]
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReleaseReceipt {
    admission: ReleaseAdmissionKind,
    engine_storage: u32,
    schema_version: u32,
    dependency_digest: VerifiedDigest,
    artifact_set_digest: VerifiedDigest,
    limit_profile_digest: VerifiedDigest,
}

impl VerifiedReleaseReceipt {
    pub fn verify(
        active: &SourceEnvironment<'_>,
        receipt: &SourceReceiptEvidence<'_>,
    ) -> Result<Self, SourceEvidenceError> {
        let admission = check_source_evidence_compatibility(&active.to_core(), &receipt.to_core())
            .map_err(map_source_rejection)?;
        Ok(Self {
            admission: map_release_admission(admission),
            engine_storage: receipt.engine_storage,
            schema_version: receipt.schema_version,
            dependency_digest: receipt.dependency_digest,
            artifact_set_digest: receipt.artifact_set_digest,
            limit_profile_digest: receipt.limit_profile_digest,
        })
    }

    pub fn revalidate(
        &self,
        active: &SourceEnvironment<'_>,
    ) -> Result<ReleaseAdmissionKind, SourceEvidenceError> {
        let claim = SourceReceiptClaim {
            engine_storage: self.engine_storage,
            schema_version: self.schema_version,
            lock_format: PACK_LOCK_FORMAT,
            dependency_digest: self.dependency_digest.raw,
            artifact_set_digest: self.artifact_set_digest.raw,
            limit_profile_digest: self.limit_profile_digest.raw,
        };
        let admission = check_source_evidence_compatibility(&active.to_core(), &claim)
            .map_err(map_source_rejection)?;
        Ok(map_release_admission(admission))
    }

    #[must_use]
    pub const fn admission(&self) -> ReleaseAdmissionKind {
        self.admission
    }

    #[must_use]
    pub const fn engine_storage(&self) -> u32 {
        self.engine_storage
    }

    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    #[must_use]
    pub const fn dependency_digest(&self) -> VerifiedDigest {
        self.dependency_digest
    }

    #[must_use]
    pub const fn artifact_set_digest(&self) -> VerifiedDigest {
        self.artifact_set_digest
    }

    #[must_use]
    pub const fn limit_profile_digest(&self) -> VerifiedDigest {
        self.limit_profile_digest
    }
}

#[doc = r"```compile_fail,E0451
use norn_kernel::limits::CompatibleSourceBundle;
fn missing<T>() -> T { unreachable!() }
fn forge() -> CompatibleSourceBundle {
    CompatibleSourceBundle {
        receipt: missing(),
        kind: missing(),
        lifecycle: missing(),
        direct_write_permitted: true,
    }
}
```"]
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibleSourceBundle {
    receipt: VerifiedReleaseReceipt,
    kind: ArtifactKind,
    lifecycle: ArtifactLifecycle,
    direct_write_permitted: bool,
}

impl CompatibleSourceBundle {
    pub fn admit_governed(
        receipt: VerifiedReleaseReceipt,
        kind: ArtifactKind,
        lifecycle: ArtifactLifecycle,
        dependency_integrity: IntegrityLevel,
        bundle_integrity: IntegrityLevel,
    ) -> Result<Self, SourceEvidenceError> {
        let joined = integrity_join(dependency_integrity, bundle_integrity);
        if !integrity_flows_to(joined, IntegrityLevel::Trusted) {
            return Err(SourceEvidenceError::UntrustedSourceIntegrity);
        }
        let direct_write_permitted = direct_artifact_write_allowed(&kind, &lifecycle);
        Ok(Self {
            receipt,
            kind,
            lifecycle,
            direct_write_permitted,
        })
    }

    pub fn admit_direct_write(
        receipt: VerifiedReleaseReceipt,
        kind: ArtifactKind,
        lifecycle: ArtifactLifecycle,
        dependency_integrity: IntegrityLevel,
        bundle_integrity: IntegrityLevel,
    ) -> Result<Self, SourceEvidenceError> {
        let joined = integrity_join(dependency_integrity, bundle_integrity);
        if !integrity_flows_to(joined, IntegrityLevel::Trusted) {
            return Err(SourceEvidenceError::UntrustedSourceIntegrity);
        }
        if !direct_artifact_write_allowed(&kind, &lifecycle) {
            return Err(SourceEvidenceError::DirectWriteRefused { kind, lifecycle });
        }
        Ok(Self {
            receipt,
            kind,
            lifecycle,
            direct_write_permitted: true,
        })
    }

    pub fn revalidate_after_upgrade(
        &self,
        active: &SourceEnvironment<'_>,
    ) -> Result<ReleaseAdmissionKind, SourceEvidenceError> {
        self.receipt.revalidate(active)
    }

    pub const fn receipt(&self) -> &VerifiedReleaseReceipt {
        &self.receipt
    }

    #[must_use]
    pub const fn kind(&self) -> &ArtifactKind {
        &self.kind
    }

    #[must_use]
    pub const fn lifecycle(&self) -> &ArtifactLifecycle {
        &self.lifecycle
    }

    #[must_use]
    pub const fn direct_write_permitted(&self) -> bool {
        self.direct_write_permitted
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ExecutionBoundsError {
    #[error("engine release window is invalid")]
    InvalidEngineWindow,
    #[error("incompatible engine release: {0}")]
    IncompatibleEngine(#[source] ReleaseCompatibilityError),
    #[error("runtime fuel limit {runtime} loosens admitted limit {admitted}")]
    LoosenedFuelLimit { runtime: u64, admitted: u64 },
    #[error("runtime slice max_records {runtime} loosens admitted limit {admitted}")]
    LoosenedSliceRecords { runtime: u32, admitted: u32 },
    #[error("runtime slice max_canonical_bytes {runtime} loosens admitted limit {admitted}")]
    LoosenedSliceBytes { runtime: u64, admitted: u64 },
    #[error("runtime slice max_relation_depth {runtime} loosens admitted limit {admitted}")]
    LoosenedSliceDepth { runtime: u32, admitted: u32 },
    #[error("runtime envelope max_output_bytes {runtime} loosens admitted limit {admitted}")]
    LoosenedOutputBytes { runtime: u64, admitted: u64 },
    #[error("runtime envelope max_events {runtime} loosens admitted limit {admitted}")]
    LoosenedMaxEvents { runtime: u32, admitted: u32 },
    #[error("runtime envelope max_commands {runtime} loosens admitted limit {admitted}")]
    LoosenedMaxCommands { runtime: u32, admitted: u32 },
    #[error("runtime envelope max_timers {runtime} loosens admitted limit {admitted}")]
    LoosenedMaxTimers { runtime: u32, admitted: u32 },
}

const fn map_bounds_rejection(rejection: BoundsRejection) -> ExecutionBoundsError {
    match rejection {
        BoundsRejection::InvalidEngineWindow => ExecutionBoundsError::InvalidEngineWindow,
        BoundsRejection::IncompatibleEngine(err) => {
            ExecutionBoundsError::IncompatibleEngine(map_release_rejection(err))
        }
        BoundsRejection::LoosenedFuelLimit { runtime, admitted } => {
            ExecutionBoundsError::LoosenedFuelLimit { runtime, admitted }
        }
        BoundsRejection::LoosenedSliceRecords { runtime, admitted } => {
            ExecutionBoundsError::LoosenedSliceRecords { runtime, admitted }
        }
        BoundsRejection::LoosenedSliceBytes { runtime, admitted } => {
            ExecutionBoundsError::LoosenedSliceBytes { runtime, admitted }
        }
        BoundsRejection::LoosenedSliceDepth { runtime, admitted } => {
            ExecutionBoundsError::LoosenedSliceDepth { runtime, admitted }
        }
        BoundsRejection::LoosenedOutputBytes { runtime, admitted } => {
            ExecutionBoundsError::LoosenedOutputBytes { runtime, admitted }
        }
        BoundsRejection::LoosenedMaxEvents { runtime, admitted } => {
            ExecutionBoundsError::LoosenedMaxEvents { runtime, admitted }
        }
        BoundsRejection::LoosenedMaxCommands { runtime, admitted } => {
            ExecutionBoundsError::LoosenedMaxCommands { runtime, admitted }
        }
        BoundsRejection::LoosenedMaxTimers { runtime, admitted } => {
            ExecutionBoundsError::LoosenedMaxTimers { runtime, admitted }
        }
    }
}

const fn profile_execution_bounds(profile: &ResourceLimitProfile) -> ExecutionBounds {
    ExecutionBounds {
        fuel_limit: profile.turn.fuel_units,
        max_slice_records: profile.slice.max_records,
        max_slice_bytes: profile.slice.max_canonical_bytes,
        max_slice_depth: profile.slice.max_relation_depth,
        max_output_bytes: profile.envelope.max_output_bytes,
        max_events: profile.envelope.max_events,
        max_commands: profile.envelope.max_commands,
        max_timers: profile.envelope.max_timers,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ExecutionLimitExceeded {
    #[error("slice limit exceeded: {0}")]
    Slice(#[source] IngressLimitExceeded),
    #[error("fuel budget exhausted: {used} > {limit}")]
    Fuel { limit: u64, used: u64 },
    #[error("fuel cost must be positive")]
    ZeroFuelCost,
    #[error("arithmetic trap refused: {0}")]
    ArithmeticTrap(#[source] QuotientRefusal),
    #[error("envelope output bytes exceeded: {actual} > {limit}")]
    EnvelopeBytes { limit: u64, actual: u64 },
    #[error("envelope events exceeded: {actual} > {limit}")]
    EnvelopeEvents { limit: u32, actual: u32 },
    #[error("envelope commands exceeded: {actual} > {limit}")]
    EnvelopeCommands { limit: u32, actual: u32 },
    #[error("envelope timers exceeded: {actual} > {limit}")]
    EnvelopeTimers { limit: u32, actual: u32 },
    #[error("execution turn already exhausted a resource bound")]
    TurnAlreadyExhausted,
}

#[doc = r"```compile_fail,E0451
use norn_kernel::limits::AdmittedRuntimeBounds;
fn missing<T>() -> T { unreachable!() }
fn forge() -> AdmittedRuntimeBounds {
    AdmittedRuntimeBounds {
        admission: missing(),
        bounds: missing(),
        qualification_ceiling_bytes: 0,
    }
}
```"]
#[doc = r"```compile_fail,E0616
use norn_kernel::limits::AdmittedRuntimeBounds;
fn loosen(mut admitted: AdmittedRuntimeBounds) {
    admitted.qualification_ceiling_bytes = u64::MAX;
}
```"]
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmittedRuntimeBounds {
    admission: ReleaseAdmissionKind,
    bounds: ExecutionBounds,
    qualification_ceiling_bytes: u64,
}

impl AdmittedRuntimeBounds {
    pub fn admit(
        stored: StoredReleaseStamp<'_>,
        engine: EngineReleaseWindow,
        runtime: &ResourceLimitProfile,
        admitted: &ResourceLimitProfile,
    ) -> Result<Self, ExecutionBoundsError> {
        let runtime_bounds = profile_execution_bounds(runtime);
        let admitted_bounds = profile_execution_bounds(admitted);
        let admission = admit_execution_bounds(
            stored.to_core(),
            engine.to_core(),
            runtime_bounds,
            admitted_bounds,
        )
        .map_err(map_bounds_rejection)?;
        Ok(Self {
            admission: map_release_admission(admission),
            bounds: runtime_bounds,
            qualification_ceiling_bytes: runtime.slice.qualification_ceiling_bytes,
        })
    }

    #[must_use]
    pub const fn admission(self) -> ReleaseAdmissionKind {
        self.admission
    }

    #[must_use]
    pub const fn fuel_limit(self) -> u64 {
        self.bounds.fuel_limit
    }

    #[must_use]
    pub const fn slice_limits(self) -> SliceLimits {
        SliceLimits {
            max_canonical_bytes: self.bounds.max_slice_bytes,
            max_records: self.bounds.max_slice_records,
            max_relation_depth: self.bounds.max_slice_depth,
            qualification_ceiling_bytes: self.qualification_ceiling_bytes,
        }
    }

    #[must_use]
    pub const fn envelope_limits(self) -> EnvelopeLimits {
        EnvelopeLimits {
            max_output_bytes: self.bounds.max_output_bytes,
            max_events: self.bounds.max_events,
            max_commands: self.bounds.max_commands,
            max_timers: self.bounds.max_timers,
        }
    }

    pub const fn begin_turn(self) -> CheckedExecutionLimits {
        CheckedExecutionLimits {
            admission: self.admission,
            slice: SliceMeter::new(self.slice_limits()),
            fuel: TurnFuel::new(self.bounds.fuel_limit),
            envelope: self.envelope_limits(),
            exhausted: false,
        }
    }
}

#[doc = r"```compile_fail,E0451
use norn_kernel::limits::CheckedEnvelopeOutput;
fn forge() -> CheckedEnvelopeOutput {
    CheckedEnvelopeOutput {
        serialized_bytes: 0,
        events: 0,
        commands: 0,
        timers: 0,
    }
}
```"]
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CheckedEnvelopeOutput {
    serialized_bytes: u64,
    events: u32,
    commands: u32,
    timers: u32,
}

impl CheckedEnvelopeOutput {
    #[must_use]
    pub const fn serialized_bytes(self) -> u64 {
        self.serialized_bytes
    }

    #[must_use]
    pub const fn events(self) -> u32 {
        self.events
    }

    #[must_use]
    pub const fn commands(self) -> u32 {
        self.commands
    }

    #[must_use]
    pub const fn timers(self) -> u32 {
        self.timers
    }
}

#[doc = r"```compile_fail,E0451
use norn_kernel::limits::CheckedExecutionLimits;
fn missing<T>() -> T { unreachable!() }
fn forge() -> CheckedExecutionLimits {
    CheckedExecutionLimits {
        admission: missing(),
        slice: missing(),
        fuel: missing(),
        envelope: missing(),
        exhausted: false,
    }
}
```"]
#[doc = r"```compile_fail,E0616
use norn_kernel::limits::CheckedExecutionLimits;
fn reset(mut limits: CheckedExecutionLimits) {
    limits.exhausted = false;
}
```"]
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct CheckedExecutionLimits {
    admission: ReleaseAdmissionKind,
    slice: SliceMeter,
    fuel: TurnFuel,
    envelope: EnvelopeLimits,
    exhausted: bool,
}

impl CheckedExecutionLimits {
    pub fn admit_slice_record(
        &mut self,
        canonical_bytes: u64,
        relation_depth: u32,
    ) -> Result<(), ExecutionLimitExceeded> {
        if self.exhausted {
            return Err(ExecutionLimitExceeded::TurnAlreadyExhausted);
        }
        match self.slice.admit_record(canonical_bytes, relation_depth) {
            Ok(()) => Ok(()),
            Err(err) => {
                self.exhausted = true;
                Err(ExecutionLimitExceeded::Slice(err))
            }
        }
    }

    pub fn charge_fuel(&mut self, units: u64) -> Result<(), ExecutionLimitExceeded> {
        if self.exhausted {
            return Err(ExecutionLimitExceeded::TurnAlreadyExhausted);
        }
        if units == 0 {
            self.exhausted = true;
            return Err(ExecutionLimitExceeded::ZeroFuelCost);
        }
        match self.fuel.charge(units) {
            Ok(()) => Ok(()),
            Err(err) => {
                self.exhausted = true;
                Err(ExecutionLimitExceeded::Fuel {
                    limit: err.limit,
                    used: err.used,
                })
            }
        }
    }

    pub fn eval_scaled_quotient(
        &mut self,
        fuel_cost: u64,
        rounding: Rounding,
        numerator: i128,
        denominator: i128,
    ) -> Result<i128, ExecutionLimitExceeded> {
        self.charge_fuel(fuel_cost)?;
        match rounded_quotient(rounding, numerator, denominator) {
            Ok(value) => Ok(value),
            Err(trap) => {
                self.exhausted = true;
                Err(ExecutionLimitExceeded::ArithmeticTrap(trap))
            }
        }
    }

    pub fn finish_envelope(
        self,
        serialized_bytes: u64,
        events: u32,
        commands: u32,
        timers: u32,
    ) -> Result<CheckedEnvelopeOutput, ExecutionLimitExceeded> {
        if self.exhausted || self.slice.refused().is_some() {
            return Err(ExecutionLimitExceeded::TurnAlreadyExhausted);
        }
        if let Err(EnvelopeBoundRefusal { limit, actual }) =
            check_envelope_bound(self.envelope.max_output_bytes, serialized_bytes)
        {
            return Err(ExecutionLimitExceeded::EnvelopeBytes { limit, actual });
        }
        let caps = EnvelopeCountCaps {
            max_events: self.envelope.max_events,
            max_commands: self.envelope.max_commands,
            max_timers: self.envelope.max_timers,
        };
        let counts = EnvelopeCounts {
            events,
            commands,
            timers,
        };
        if let Err(EnvelopeCountRefusal {
            kind,
            limit,
            actual,
        }) = check_envelope_counts(caps, counts)
        {
            return Err(match kind {
                EnvelopeCountKind::Events => {
                    ExecutionLimitExceeded::EnvelopeEvents { limit, actual }
                }
                EnvelopeCountKind::Commands => {
                    ExecutionLimitExceeded::EnvelopeCommands { limit, actual }
                }
                EnvelopeCountKind::Timers => {
                    ExecutionLimitExceeded::EnvelopeTimers { limit, actual }
                }
            });
        }
        Ok(CheckedEnvelopeOutput {
            serialized_bytes,
            events,
            commands,
            timers,
        })
    }

    #[must_use]
    pub const fn admission(&self) -> ReleaseAdmissionKind {
        self.admission
    }

    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    #[must_use]
    pub const fn fuel_remaining(&self) -> u64 {
        self.fuel.remaining()
    }

    #[must_use]
    pub const fn fuel_spent(&self) -> u64 {
        self.fuel.spent()
    }

    #[must_use]
    pub const fn slice_bytes(&self) -> u64 {
        self.slice.bytes()
    }

    #[must_use]
    pub const fn slice_records(&self) -> u32 {
        self.slice.records()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(byte: char) -> VerifiedDigest {
        let hex: String = std::iter::repeat_n(byte, 64).collect();
        VerifiedDigest::parse_hex(&hex).expect("valid hex digest")
    }

    fn v14_window() -> EngineReleaseWindow {
        EngineReleaseWindow {
            storage: 14,
            reads_through: 18,
            upgrades_from: 14,
        }
    }

    fn v14_env() -> SourceEnvironment<'static> {
        SourceEnvironment {
            engine: v14_window(),
            min_evidence_engine: 14,
            schema_version: 2,
            lock_format: PACK_LOCK_FORMAT,
            dependency_digest: sample_digest('a'),
            artifact_set_digest: sample_digest('b'),
            limit_profile_digest: sample_digest('c'),
        }
    }

    fn v14_receipt() -> SourceReceiptEvidence<'static> {
        SourceReceiptEvidence {
            engine_storage: 14,
            schema_version: 2,
            lock_format: PACK_LOCK_FORMAT,
            dependency_digest: sample_digest('a'),
            artifact_set_digest: sample_digest('b'),
            limit_profile_digest: sample_digest('c'),
        }
    }

    #[test]
    fn verified_release_receipt_invalidates_upgrade_and_drift() {
        let env = v14_env();
        let receipt = VerifiedReleaseReceipt::verify(&env, &v14_receipt())
            .expect("matching source receipt must verify");
        assert_eq!(receipt.admission(), ReleaseAdmissionKind::Current);

        let mut upgraded = env.clone();
        upgraded.min_evidence_engine = 15;
        assert!(
            matches!(
                receipt.revalidate(&upgraded),
                Err(SourceEvidenceError::StaleEngineEvidence {
                    receipt_engine: 14,
                    min_evidence_engine: 15,
                })
            ),
            "upgrade must invalidate stale source receipt"
        );

        let mut drifted_schema = v14_receipt();
        drifted_schema.schema_version = 1;
        assert!(
            matches!(
                VerifiedReleaseReceipt::verify(&env, &drifted_schema),
                Err(SourceEvidenceError::SchemaVersionDrift {
                    active: 2,
                    receipt: 1,
                })
            ),
            "schema drift must be refused"
        );

        let mut drifted_deps = v14_receipt();
        drifted_deps.dependency_digest = sample_digest('d');
        assert!(
            matches!(
                VerifiedReleaseReceipt::verify(&env, &drifted_deps),
                Err(SourceEvidenceError::DependencyDigestDrift)
            ),
            "dependency digest drift must be refused"
        );

        let mut downgraded = v14_receipt();
        downgraded.engine_storage = 19;
        assert!(
            matches!(
                VerifiedReleaseReceipt::verify(&env, &downgraded),
                Err(SourceEvidenceError::IncompatibleEngine(
                    ReleaseCompatibilityError::Downgrade {
                        cell: 19,
                        reads_through: 18,
                    }
                ))
            ),
            "engine downgrade must be refused"
        );
    }

    #[test]
    fn compatible_source_bundle_enforces_governance_and_integrity() {
        let receipt =
            VerifiedReleaseReceipt::verify(&v14_env(), &v14_receipt()).expect("valid receipt");

        let direct_schema = CompatibleSourceBundle::admit_direct_write(
            receipt.clone(),
            ArtifactKind::SourceSchema,
            ArtifactLifecycle::Active,
            IntegrityLevel::Trusted,
            IntegrityLevel::Trusted,
        )
        .expect("evidence-only source schema remains directly writable");
        assert!(direct_schema.direct_write_permitted());

        assert!(
            matches!(
                CompatibleSourceBundle::admit_direct_write(
                    receipt.clone(),
                    ArtifactKind::Entity,
                    ArtifactLifecycle::Active,
                    IntegrityLevel::Trusted,
                    IntegrityLevel::Trusted,
                ),
                Err(SourceEvidenceError::DirectWriteRefused { .. })
            ),
            "authority-bearing active artifact direct write must be refused"
        );

        assert!(
            matches!(
                CompatibleSourceBundle::admit_governed(
                    receipt.clone(),
                    ArtifactKind::Entity,
                    ArtifactLifecycle::Active,
                    IntegrityLevel::Untrusted,
                    IntegrityLevel::Trusted,
                ),
                Err(SourceEvidenceError::UntrustedSourceIntegrity)
            ),
            "untrusted dependency integrity must be refused"
        );

        let governed = CompatibleSourceBundle::admit_governed(
            receipt,
            ArtifactKind::Entity,
            ArtifactLifecycle::Active,
            IntegrityLevel::Trusted,
            IntegrityLevel::Trusted,
        )
        .expect("trusted governed bundle must admit");
        assert!(!governed.direct_write_permitted());
    }

    #[test]
    fn admitted_runtime_bounds_rejects_loosened_caps_and_incompatible_release() {
        let admitted = ResourceLimitProfile::norn_limits_v1();
        let stamp = StoredReleaseStamp::Stamped {
            format: ENGINE_STAMP_FORMAT,
            storage: 14,
        };
        let bounds = AdmittedRuntimeBounds::admit(stamp, v14_window(), &admitted, &admitted)
            .expect("matching profile must admit");
        assert_eq!(bounds.admission(), ReleaseAdmissionKind::Current);

        let mut looser_fuel = admitted.clone();
        looser_fuel.turn.fuel_units = admitted.turn.fuel_units.saturating_add(1);
        assert!(
            matches!(
                AdmittedRuntimeBounds::admit(stamp, v14_window(), &looser_fuel, &admitted),
                Err(ExecutionBoundsError::LoosenedFuelLimit { .. })
            ),
            "loosened fuel limit must be refused"
        );

        let mut looser_slice = admitted.clone();
        looser_slice.slice.max_canonical_bytes =
            admitted.slice.max_canonical_bytes.saturating_add(1);
        assert!(
            matches!(
                AdmittedRuntimeBounds::admit(stamp, v14_window(), &looser_slice, &admitted),
                Err(ExecutionBoundsError::LoosenedSliceBytes { .. })
            ),
            "loosened slice bytes limit must be refused"
        );

        let downgrade = StoredReleaseStamp::Stamped {
            format: ENGINE_STAMP_FORMAT,
            storage: 19,
        };
        assert!(
            matches!(
                AdmittedRuntimeBounds::admit(downgrade, v14_window(), &admitted, &admitted),
                Err(ExecutionBoundsError::IncompatibleEngine(
                    ReleaseCompatibilityError::Downgrade { .. }
                ))
            ),
            "incompatible engine downgrade must be refused"
        );
    }

    #[test]
    fn checked_execution_limits_refuses_cleanly_and_stays_exhausted() {
        let admitted = ResourceLimitProfile::norn_limits_v1();
        let mut tighter = admitted.clone();
        tighter.turn.fuel_units = 100;
        tighter.slice.max_records = 2;
        tighter.slice.max_canonical_bytes = 256;
        tighter.slice.max_relation_depth = 1;
        tighter.envelope.max_output_bytes = 128;
        tighter.envelope.max_events = 2;

        let stamp = StoredReleaseStamp::Stamped {
            format: ENGINE_STAMP_FORMAT,
            storage: 14,
        };
        let bounds = AdmittedRuntimeBounds::admit(stamp, v14_window(), &tighter, &admitted)
            .expect("tighter runtime caps must admit");
        let mut turn = bounds.begin_turn();
        turn.admit_slice_record(100, 1).expect("first slice record");
        turn.charge_fuel(50).expect("first fuel charge");
        let quotient = turn
            .eval_scaled_quotient(10, Rounding::Refuse, 10, 2)
            .expect("exact quotient within fuel budget");
        assert_eq!(quotient, 5);
        assert_eq!(turn.fuel_spent(), 60);
        let output = turn
            .finish_envelope(64, 1, 0, 0)
            .expect("envelope within bounds");
        assert_eq!(output.serialized_bytes(), 64);

        let mut zero_cost_turn = bounds.begin_turn();
        zero_cost_turn.charge_fuel(10).expect("initial fuel charge");
        assert!(
            matches!(
                zero_cost_turn.eval_scaled_quotient(0, Rounding::Refuse, 10, 2),
                Err(ExecutionLimitExceeded::ZeroFuelCost)
            ),
            "zero-cost arithmetic must be refused"
        );
        assert!(zero_cost_turn.is_exhausted());
        assert_eq!(zero_cost_turn.fuel_spent(), 10);
        assert!(
            matches!(
                zero_cost_turn.finish_envelope(1, 0, 0, 0),
                Err(ExecutionLimitExceeded::TurnAlreadyExhausted)
            ),
            "zero-cost refusal must block envelope completion"
        );

        let mut trapped_turn = bounds.begin_turn();
        trapped_turn.charge_fuel(10).expect("initial fuel charge");
        assert!(
            matches!(
                trapped_turn.eval_scaled_quotient(1, Rounding::TowardZero, 9, 0),
                Err(ExecutionLimitExceeded::ArithmeticTrap(
                    QuotientRefusal::ZeroDivisor
                ))
            ),
            "arithmetic trap must be refused"
        );
        assert!(
            trapped_turn.is_exhausted(),
            "arithmetic trap must latch exhaustion and block envelope completion"
        );
        assert_eq!(trapped_turn.fuel_spent(), 11);
        assert!(
            matches!(
                trapped_turn.finish_envelope(1, 0, 0, 0),
                Err(ExecutionLimitExceeded::TurnAlreadyExhausted)
            ),
            "arithmetic trap must latch exhaustion and block envelope completion"
        );

        let mut exhausted_turn = bounds.begin_turn();
        exhausted_turn
            .admit_slice_record(100, 1)
            .expect("first slice record");
        exhausted_turn.charge_fuel(60).expect("first fuel charge");
        assert!(
            matches!(
                exhausted_turn.charge_fuel(41),
                Err(ExecutionLimitExceeded::Fuel {
                    limit: 100,
                    used: 101,
                })
            ),
            "fuel exhaustion must refuse cleanly"
        );
        assert!(exhausted_turn.is_exhausted());
        assert_eq!(exhausted_turn.fuel_spent(), 100);
        assert_eq!(exhausted_turn.slice_records(), 1);
        assert_eq!(exhausted_turn.slice_bytes(), 100);
        assert!(
            matches!(
                exhausted_turn.admit_slice_record(1, 0),
                Err(ExecutionLimitExceeded::TurnAlreadyExhausted)
            ),
            "exhausted turn must refuse further slice admission"
        );
        assert_eq!(exhausted_turn.slice_records(), 1);
        assert_eq!(exhausted_turn.slice_bytes(), 100);
        assert!(
            matches!(
                exhausted_turn.finish_envelope(1, 0, 0, 0),
                Err(ExecutionLimitExceeded::TurnAlreadyExhausted)
            ),
            "exhausted turn must refuse output envelope"
        );
    }
}
