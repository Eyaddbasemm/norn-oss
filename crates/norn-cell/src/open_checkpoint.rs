use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use transparency_sha2::{Digest as _, Sha256};

use crate::CellError;
pub use crate::anchor_core::{
    AnchorDigest, DurableCommit, ExternalAnchor, OpenRefusal, PublishRefusal, StoredPrefix,
    SuffixStep,
};
use crate::anchor_core::{
    OpenVerdict, PublishVerdict, decide_anchor_publish, decide_anchored_open,
};
use crate::codec::canonical_json;
use crate::engine::{SqlEngine, params_ref};
use crate::model::Model;
use crate::read::{LedgerHead, active_definition_version};
use crate::system::{META, STORE_FORMAT};
use crate::transparency::ReceiptLog;

const CHECKPOINT_META_KEY: &str = "open:checkpoint";
const CHECKPOINT_FORMAT: &str = "norn.open.checkpoint/1";
const HMAC_DOMAIN: &[u8] = b"norn.open.checkpoint.hmac/v1\0";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CheckpointKey([u8; 32]);

impl std::fmt::Debug for CheckpointKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CheckpointKey(<redacted>)")
    }
}

impl CheckpointKey {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(text: &str) -> Result<Self, CellError> {
        let bytes = decode_hex_bytes(text.trim())
            .filter(|bytes| bytes.len() == 32)
            .ok_or_else(|| {
                CellError::Encoding("an open-checkpoint key is 64 hexadecimal digits".to_owned())
            })?;
        let mut key = [0_u8; 32];
        key.copy_from_slice(&bytes);
        Ok(Self(key))
    }

    pub(crate) fn mac(&self, payload: &[u8]) -> [u8; 32] {
        let mut ipad = [0x36_u8; 64];
        let mut opad = [0x5c_u8; 64];
        for (i, &b) in self.0.iter().enumerate() {
            if let Some(slot) = ipad.get_mut(i) {
                *slot ^= b;
            }
            if let Some(slot) = opad.get_mut(i) {
                *slot ^= b;
            }
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(HMAC_DOMAIN);
        inner.update(payload);
        let inner_digest = inner.finalize();

        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_digest);
        outer.finalize().into()
    }
}

pub(crate) fn decode_hex_bytes(text: &str) -> Option<Vec<u8>> {
    hex::decode(text).ok()
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "called with `?` by SHA-256 pinned due_retry.rs"
)]
pub(crate) const fn check_fence<E: SqlEngine>(_conn: &E) -> Result<(), CellError> {
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckpointPayload {
    format: String,
    cell_id: Option<String>,
    store_format: String,
    storage_version: u32,
    ddl_hash: String,
    model_hash: String,
    active_definitions_version: Option<u64>,
    head_commit_seq: u64,
    head_ledger_seq: u64,
    head_ledger_hash: String,
    export_head_hash: Option<String>,
    merkle_root: String,
    merkle_peaks: Vec<(u8, String)>,
    quantity_boundary: Option<crate::quantity::FormatBoundary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredCheckpoint {
    payload: CheckpointPayload,
    tag: String,
}

pub(crate) struct ResumedCheckpoint {
    pub(crate) head: LedgerHead,
    pub(crate) boundary: Option<crate::quantity::FormatBoundary>,
    pub(crate) transparency: ReceiptLog,
}

fn encode_peaks(log: &ReceiptLog) -> Vec<(u8, String)> {
    log.peaks()
        .iter()
        .map(|(h, d)| (*h, hex::encode(d)))
        .collect()
}

fn decode_peaks(raw: &[(u8, String)]) -> Option<Vec<(u8, [u8; 32])>> {
    let mut out = Vec::with_capacity(raw.len());
    for (h, hex_str) in raw {
        let bytes = decode_hex_bytes(hex_str)?;
        if bytes.len() != 32 {
            return None;
        }
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&bytes);
        out.push((*h, digest));
    }
    Some(out)
}

pub(crate) fn persist<E: SqlEngine>(
    conn: &E,
    model: &Model,
    key: CheckpointKey,
    head: &LedgerHead,
    export_head_hash: Option<String>,
    boundary: Option<crate::quantity::FormatBoundary>,
    transparency: &ReceiptLog,
) -> Result<(), CellError> {
    let cell_id = crate::cell_identity::read(conn)?.map(String::from);
    let active_definitions_version = active_definition_version(conn)?;
    let payload = CheckpointPayload {
        format: CHECKPOINT_FORMAT.to_owned(),
        cell_id,
        store_format: STORE_FORMAT.to_owned(),
        storage_version: crate::engine_release::STORAGE_VERSION,
        ddl_hash: model.ddl_hash().to_owned(),
        model_hash: model.model_hash().to_owned(),
        active_definitions_version,
        head_commit_seq: head.commits,
        head_ledger_seq: head.seq,
        head_ledger_hash: head.hash.clone(),
        export_head_hash,
        merkle_root: hex::encode(transparency.root_digest()),
        merkle_peaks: encode_peaks(transparency),
        quantity_boundary: boundary,
    };
    let canonical = canonical_json(&payload)?;
    let tag = hex::encode(key.mac(canonical.as_bytes()));
    let encoded = canonical_json(&StoredCheckpoint { payload, tag })?;
    conn.execute_ref(
        &format!("INSERT OR REPLACE INTO \"{META}\" (\"key\",\"value\") VALUES (?1,?2)"),
        params_ref![CHECKPOINT_META_KEY, encoded],
    )
}

pub(crate) fn try_load_verified<E: SqlEngine>(
    conn: &E,
    model: &Model,
    key: CheckpointKey,
) -> Result<Option<ResumedCheckpoint>, CellError> {
    let Some(raw): Option<String> = conn.query_optional_ref(
        &format!("SELECT \"value\" FROM \"{META}\" WHERE \"key\"=?1"),
        params_ref![CHECKPOINT_META_KEY],
        |r| r.get(0),
    )?
    else {
        return Ok(None);
    };
    let Ok(stored) = serde_json::from_str::<StoredCheckpoint>(&raw) else {
        return Ok(None);
    };
    let Ok(canonical) = canonical_json(&stored.payload) else {
        return Ok(None);
    };
    let expected_tag = key.mac(canonical.as_bytes());
    let Some(found_tag) = decode_hex_bytes(&stored.tag).filter(|b| b.len() == 32) else {
        return Ok(None);
    };
    if !bool::from(expected_tag.ct_eq(found_tag.as_slice())) {
        return Ok(None);
    }
    let p = stored.payload;
    let current_cell_id = crate::cell_identity::read(conn)?.map(String::from);
    let current_def_ver = active_definition_version(conn)?;
    if p.format != CHECKPOINT_FORMAT
        || p.store_format != STORE_FORMAT
        || p.storage_version != crate::engine_release::STORAGE_VERSION
        || p.cell_id != current_cell_id
        || p.ddl_hash != model.ddl_hash()
        || p.model_hash != model.model_hash()
        || p.active_definitions_version != current_def_ver
    {
        return Ok(None);
    }
    let Some(peaks) = decode_peaks(&p.merkle_peaks) else {
        return Ok(None);
    };
    let Some(transparency) = ReceiptLog::from_peaks(p.head_commit_seq, peaks) else {
        return Ok(None);
    };
    if hex::encode(transparency.root_digest()) != p.merkle_root {
        return Ok(None);
    }
    if p.head_commit_seq > 0 {
        let stored_export_hash: Option<String> = conn.query_optional_ref(
            r#"SELECT "hash" FROM "_norn_export_journal" WHERE "commit_seq"=?1"#,
            params_ref![crate::read::to_i64(p.head_commit_seq, "commit_seq")?],
            |r| r.get(0),
        )?;
        if stored_export_hash != p.export_head_hash {
            return Ok(None);
        }
    }
    Ok(Some(ResumedCheckpoint {
        head: LedgerHead {
            seq: p.head_ledger_seq,
            hash: p.head_ledger_hash,
            commits: p.head_commit_seq,
        },
        boundary: p.quantity_boundary,
        transparency,
    }))
}

#[must_use]
pub const fn digest_from_bytes(bytes: [u8; 32]) -> AnchorDigest {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
        b20,
        b21,
        b22,
        b23,
        b24,
        b25,
        b26,
        b27,
        b28,
        b29,
        b30,
        b31,
    ] = bytes;
    AnchorDigest {
        words: (
            u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
            u64::from_be_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
            u64::from_be_bytes([b16, b17, b18, b19, b20, b21, b22, b23]),
            u64::from_be_bytes([b24, b25, b26, b27, b28, b29, b30, b31]),
        ),
    }
}

#[must_use]
pub const fn digest_to_bytes(digest: AnchorDigest) -> [u8; 32] {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = digest.words.0.to_be_bytes();
    let [b8, b9, b10, b11, b12, b13, b14, b15] = digest.words.1.to_be_bytes();
    let [b16, b17, b18, b19, b20, b21, b22, b23] = digest.words.2.to_be_bytes();
    let [b24, b25, b26, b27, b28, b29, b30, b31] = digest.words.3.to_be_bytes();
    [
        b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18, b19,
        b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31,
    ]
}

pub fn digest_from_hex(text: &str) -> Result<AnchorDigest, CellError> {
    let bytes = decode_hex_bytes(text.trim())
        .filter(|decoded| decoded.len() == 32)
        .ok_or_else(|| {
            CellError::Encoding("an anchor digest is 64 hexadecimal digits".to_owned())
        })?;
    let mut raw = [0_u8; 32];
    raw.copy_from_slice(&bytes);
    Ok(digest_from_bytes(raw))
}

#[doc = r"```compile_fail,E0451
use norn_cell::{AnchorDigest, ExternalAnchor, VerifiedAnchoredOpen};
fn forge(anchor: ExternalAnchor, root: AnchorDigest) -> VerifiedAnchoredOpen {
    VerifiedAnchoredOpen {
        anchor,
        generation: 1,
        head_epoch: 1,
        head_seq: 1,
        head_history_root: root,
        head_state_root: root,
        verified_suffix_len: 0,
    }
}
```"]
#[doc = r"```compile_fail,E0616
use norn_cell::VerifiedAnchoredOpen;
fn tamper(mut open: VerifiedAnchoredOpen) {
    open.head_seq = 0;
}
```"]
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAnchoredOpen {
    anchor: ExternalAnchor,
    generation: u64,
    head_epoch: u64,
    head_seq: u64,
    head_history_root: AnchorDigest,
    head_state_root: AnchorDigest,
    verified_suffix_len: usize,
}

impl VerifiedAnchoredOpen {
    pub fn verify(
        anchor: &ExternalAnchor,
        stored: &StoredPrefix,
        suffix_steps: &[SuffixStep],
    ) -> Result<Self, OpenRefusal> {
        match decide_anchored_open(anchor, stored, suffix_steps) {
            OpenVerdict::OpenFast {
                head_seq,
                head_epoch,
                head_history_root,
                head_state_root,
            } => Ok(Self {
                anchor: *anchor,
                generation: stored.generation,
                head_epoch,
                head_seq,
                head_history_root,
                head_state_root,
                verified_suffix_len: suffix_steps.len(),
            }),
            OpenVerdict::Refuse(reason) => Err(reason),
        }
    }

    #[must_use]
    pub const fn anchor(&self) -> &ExternalAnchor {
        &self.anchor
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn head_epoch(&self) -> u64 {
        self.head_epoch
    }

    #[must_use]
    pub const fn head_seq(&self) -> u64 {
        self.head_seq
    }

    #[must_use]
    pub const fn head_history_root(&self) -> AnchorDigest {
        self.head_history_root
    }

    #[must_use]
    pub const fn head_state_root(&self) -> AnchorDigest {
        self.head_state_root
    }

    #[must_use]
    pub const fn verified_suffix_len(&self) -> usize {
        self.verified_suffix_len
    }
}

#[doc = r"```compile_fail,E0451
use norn_cell::{ExternalAnchor, VerifiedAnchorPublish};
fn forge(anchor: ExternalAnchor) -> VerifiedAnchorPublish {
    VerifiedAnchorPublish {
        expected_previous: None,
        anchor,
    }
}
```"]
#[doc = r"```compile_fail,E0616
use norn_cell::VerifiedAnchorPublish;
fn tamper(mut published: VerifiedAnchorPublish) {
    published.anchor.commit_seq = 0;
}
```"]
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAnchorPublish {
    expected_previous: Option<ExternalAnchor>,
    anchor: ExternalAnchor,
}

impl VerifiedAnchorPublish {
    pub fn prepare(
        prev_anchor: Option<&ExternalAnchor>,
        durable_commit: &DurableCommit,
        suffix_from_prior: &[SuffixStep],
        active_lease_generation: u64,
    ) -> Result<Self, PublishRefusal> {
        match decide_anchor_publish(
            prev_anchor,
            durable_commit,
            suffix_from_prior,
            active_lease_generation,
        ) {
            PublishVerdict::Publish(anchor) => Ok(Self {
                expected_previous: prev_anchor.copied(),
                anchor,
            }),
            PublishVerdict::Refuse(reason) => Err(reason),
        }
    }

    #[must_use]
    pub const fn expected_previous(&self) -> Option<&ExternalAnchor> {
        self.expected_previous.as_ref()
    }

    #[must_use]
    pub const fn anchor(&self) -> &ExternalAnchor {
        &self.anchor
    }

    #[must_use]
    pub const fn into_anchor(self) -> ExternalAnchor {
        self.anchor
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AnchorDigest, DurableCommit, ExternalAnchor, OpenRefusal, PublishRefusal, StoredPrefix,
        SuffixStep, VerifiedAnchorPublish, VerifiedAnchoredOpen, digest_from_bytes,
        digest_from_hex, digest_to_bytes,
    };

    const fn digest(seed: u64) -> AnchorDigest {
        AnchorDigest {
            words: (
                seed,
                seed.wrapping_add(1),
                seed.wrapping_add(2),
                seed.wrapping_add(3),
            ),
        }
    }

    fn base_anchor() -> ExternalAnchor {
        ExternalAnchor {
            cell_hash: digest(10),
            generation: 2,
            epoch: 3,
            commit_seq: 100,
            history_root: digest(100),
            state_root: digest(200),
        }
    }

    fn matching_stored(anchor: &ExternalAnchor, commit_seq: u64) -> StoredPrefix {
        StoredPrefix {
            cell_hash: anchor.cell_hash,
            generation: anchor.generation,
            epoch: anchor.epoch,
            head_epoch: anchor.epoch,
            commit_seq,
            anchor_prefix_history_root: anchor.history_root,
            anchor_prefix_state_root: anchor.state_root,
            head_history_root: anchor.history_root,
            head_state_root: anchor.state_root,
        }
    }

    #[test]
    fn fast_open_exact_anchor_and_epoch_advancing_suffix_chain() {
        let anchor = base_anchor();
        let stored_exact = matching_stored(&anchor, 100);
        let opened_exact = VerifiedAnchoredOpen::verify(&anchor, &stored_exact, &[]);
        assert!(matches!(
            opened_exact,
            Ok(open)
                if open.head_seq() == 100
                    && open.head_epoch() == 3
                    && open.head_history_root() == anchor.history_root
                    && open.head_state_root() == anchor.state_root
                    && open.verified_suffix_len() == 0
                    && open.generation() == 2
                    && *open.anchor() == anchor
        ));

        let suffix = [
            SuffixStep {
                seq: 101,
                epoch: 3,
                prev_history_root: digest(100),
                next_history_root: digest(101),
                next_state_root: digest(201),
            },
            SuffixStep {
                seq: 102,
                epoch: 4,
                prev_history_root: digest(101),
                next_history_root: digest(102),
                next_state_root: digest(202),
            },
            SuffixStep {
                seq: 103,
                epoch: 4,
                prev_history_root: digest(102),
                next_history_root: digest(103),
                next_state_root: digest(203),
            },
        ];
        let mut stored_ahead = matching_stored(&anchor, 103);
        stored_ahead.generation = 3;
        stored_ahead.head_epoch = 4;
        stored_ahead.head_history_root = digest(103);
        stored_ahead.head_state_root = digest(203);
        let opened_suffix = VerifiedAnchoredOpen::verify(&anchor, &stored_ahead, &suffix);
        assert!(matches!(
            opened_suffix,
            Ok(open)
                if open.head_seq() == 103
                    && open.head_epoch() == 4
                    && open.head_history_root() == digest(103)
                    && open.head_state_root() == digest(203)
                    && open.verified_suffix_len() == 3
                    && open.generation() == 3
        ));
    }

    #[test]
    fn open_refuses_prefix_rollback_and_tamper_faults() {
        let anchor = base_anchor();

        let rollback = matching_stored(&anchor, 99);
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &rollback, &[]),
            Err(OpenRefusal::Rollback)
        );

        let mut tampered_state = matching_stored(&anchor, 100);
        tampered_state.anchor_prefix_state_root = digest(999);
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &tampered_state, &[]),
            Err(OpenRefusal::StateRootMismatch)
        );

        let mut tampered_head_state = matching_stored(&anchor, 100);
        tampered_head_state.head_state_root = digest(997);
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &tampered_head_state, &[]),
            Err(OpenRefusal::HeadStateRootMismatch)
        );

        let mut tampered_history = matching_stored(&anchor, 100);
        tampered_history.anchor_prefix_history_root = digest(998);
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &tampered_history, &[]),
            Err(OpenRefusal::HistoryRootMismatch)
        );

        let mut stale_gen = matching_stored(&anchor, 100);
        stale_gen.generation = 1;
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &stale_gen, &[]),
            Err(OpenRefusal::GenerationRegression)
        );

        let mut wrong_epoch = matching_stored(&anchor, 100);
        wrong_epoch.epoch = 4;
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &wrong_epoch, &[]),
            Err(OpenRefusal::EpochMismatch)
        );

        let mut wrong_cell = matching_stored(&anchor, 100);
        wrong_cell.cell_hash = digest(99);
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &wrong_cell, &[]),
            Err(OpenRefusal::CellHashMismatch)
        );
    }

    #[test]
    fn open_refuses_suffix_gap_epoch_regression_chain_break_and_head_tamper() {
        let anchor = base_anchor();
        let mut stored_ahead = matching_stored(&anchor, 102);
        stored_ahead.head_history_root = digest(102);
        stored_ahead.head_state_root = digest(202);
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &stored_ahead, &[]),
            Err(OpenRefusal::SuffixGap)
        );

        let bad_seq = [SuffixStep {
            seq: 102,
            epoch: 3,
            prev_history_root: digest(100),
            next_history_root: digest(102),
            next_state_root: digest(202),
        }];
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &stored_ahead, &bad_seq),
            Err(OpenRefusal::SuffixGap)
        );

        let regressed_epoch = [
            SuffixStep {
                seq: 101,
                epoch: 4,
                prev_history_root: digest(100),
                next_history_root: digest(101),
                next_state_root: digest(201),
            },
            SuffixStep {
                seq: 102,
                epoch: 3,
                prev_history_root: digest(101),
                next_history_root: digest(102),
                next_state_root: digest(202),
            },
        ];
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &stored_ahead, &regressed_epoch),
            Err(OpenRefusal::EpochRegression)
        );

        let step_101 = SuffixStep {
            seq: 101,
            epoch: 3,
            prev_history_root: digest(100),
            next_history_root: digest(101),
            next_state_root: digest(201),
        };
        let broken_link = [
            step_101,
            SuffixStep {
                seq: 102,
                epoch: 3,
                prev_history_root: digest(777),
                next_history_root: digest(102),
                next_state_root: digest(202),
            },
        ];
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &stored_ahead, &broken_link),
            Err(OpenRefusal::SuffixChainBreak)
        );

        let valid_suffix = [
            step_101,
            SuffixStep {
                seq: 102,
                epoch: 3,
                prev_history_root: digest(101),
                next_history_root: digest(102),
                next_state_root: digest(202),
            },
        ];
        let mut tampered_head_state = stored_ahead;
        tampered_head_state.head_state_root = digest(995);
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &tampered_head_state, &valid_suffix),
            Err(OpenRefusal::HeadStateRootMismatch)
        );

        let mut tampered_head_history = stored_ahead;
        tampered_head_history.head_history_root = digest(994);
        assert_eq!(
            VerifiedAnchoredOpen::verify(&anchor, &tampered_head_history, &valid_suffix),
            Err(OpenRefusal::HeadHistoryRootMismatch)
        );
    }

    #[test]
    fn publish_refuses_stale_lease_ahead_equivocation_and_fork() {
        let first_commit = DurableCommit {
            cell_hash: digest(10),
            generation: 1,
            epoch: 1,
            durable_commit_seq: 5,
            target_commit_seq: 5,
            history_root: digest(50),
            state_root: digest(60),
        };
        let first = VerifiedAnchorPublish::prepare(None, &first_commit, &[], 1);
        assert!(first.is_ok());
        let Ok(first_witness) = first else {
            return;
        };
        assert_eq!(first_witness.expected_previous(), None);
        let prev = first_witness.into_anchor();

        assert_eq!(
            VerifiedAnchorPublish::prepare(Some(&prev), &first_commit, &[], 2),
            Err(PublishRefusal::StaleLeaseGeneration)
        );

        let ahead = DurableCommit {
            durable_commit_seq: 5,
            target_commit_seq: 6,
            ..first_commit
        };
        assert_eq!(
            VerifiedAnchorPublish::prepare(Some(&prev), &ahead, &[], 1),
            Err(PublishRefusal::AheadOfDurableCommit)
        );

        assert_eq!(
            VerifiedAnchorPublish::prepare(Some(&prev), &first_commit, &[], 0),
            Err(PublishRefusal::ZeroGeneration)
        );

        let same_gen_equivocation = DurableCommit {
            state_root: digest(998),
            ..first_commit
        };
        assert_eq!(
            VerifiedAnchorPublish::prepare(Some(&prev), &same_gen_equivocation, &[], 1),
            Err(PublishRefusal::Equivocation)
        );

        let cross_gen_equivocation = DurableCommit {
            generation: 2,
            state_root: digest(999),
            ..first_commit
        };
        assert_eq!(
            VerifiedAnchorPublish::prepare(Some(&prev), &cross_gen_equivocation, &[], 2),
            Err(PublishRefusal::Equivocation)
        );

        let forked_advance = DurableCommit {
            generation: 2,
            durable_commit_seq: 7,
            target_commit_seq: 7,
            history_root: digest(70),
            state_root: digest(80),
            ..first_commit
        };
        let broken_suffix = [
            SuffixStep {
                seq: 6,
                epoch: 1,
                prev_history_root: digest(888),
                next_history_root: digest(60),
                next_state_root: digest(70),
            },
            SuffixStep {
                seq: 7,
                epoch: 1,
                prev_history_root: digest(60),
                next_history_root: digest(70),
                next_state_root: digest(80),
            },
        ];
        assert_eq!(
            VerifiedAnchorPublish::prepare(Some(&prev), &forked_advance, &broken_suffix, 2),
            Err(PublishRefusal::HistoryFork)
        );
        assert_eq!(
            VerifiedAnchorPublish::prepare(Some(&prev), &forked_advance, &[], 2),
            Err(PublishRefusal::HistoryFork)
        );
    }

    #[test]
    fn publish_enforces_monotonic_failover_and_cas_predecessor() {
        let first_commit = DurableCommit {
            cell_hash: digest(10),
            generation: 1,
            epoch: 1,
            durable_commit_seq: 5,
            target_commit_seq: 5,
            history_root: digest(50),
            state_root: digest(60),
        };
        let first = VerifiedAnchorPublish::prepare(None, &first_commit, &[], 1);
        assert!(first.is_ok());
        let Ok(first_witness) = first else {
            return;
        };
        let prev = first_witness.into_anchor();

        let idempotent = VerifiedAnchorPublish::prepare(Some(&prev), &first_commit, &[], 1);
        assert!(matches!(
            idempotent,
            Ok(w) if *w.anchor() == prev && w.expected_previous() == Some(&prev)
        ));

        let failover_rollback = DurableCommit {
            generation: 2,
            durable_commit_seq: 4,
            target_commit_seq: 4,
            ..first_commit
        };
        assert_eq!(
            VerifiedAnchorPublish::prepare(Some(&prev), &failover_rollback, &[], 2),
            Err(PublishRefusal::CommitSeqRegression)
        );

        let next_commit = DurableCommit {
            cell_hash: digest(10),
            generation: 2,
            epoch: 2,
            durable_commit_seq: 7,
            target_commit_seq: 7,
            history_root: digest(70),
            state_root: digest(80),
        };
        let advance_suffix = [
            SuffixStep {
                seq: 6,
                epoch: 1,
                prev_history_root: digest(50),
                next_history_root: digest(60),
                next_state_root: digest(70),
            },
            SuffixStep {
                seq: 7,
                epoch: 2,
                prev_history_root: digest(60),
                next_history_root: digest(70),
                next_state_root: digest(80),
            },
        ];
        let failover_advance =
            VerifiedAnchorPublish::prepare(Some(&prev), &next_commit, &advance_suffix, 2);
        assert!(matches!(
            failover_advance,
            Ok(w)
                if w.anchor().generation == 2
                    && w.anchor().commit_seq == 7
                    && w.expected_previous() == Some(&prev)
        ));
        let Ok(gen2_witness) = failover_advance else {
            return;
        };
        let gen2 = gen2_witness.into_anchor();
        let stale_gen_commit = DurableCommit {
            generation: 1,
            ..next_commit
        };
        assert_eq!(
            VerifiedAnchorPublish::prepare(Some(&gen2), &stale_gen_commit, &[], 1),
            Err(PublishRefusal::GenerationRegression)
        );
    }

    #[test]
    fn digest_byte_and_hex_round_trip() {
        let raw = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
            0xdc, 0xfe, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0xdd, 0xee, 0xff,
        ];
        let parsed = digest_from_bytes(raw);
        assert_eq!(digest_to_bytes(parsed), raw);
        let hex_text = hex::encode(raw);
        assert_eq!(digest_from_hex(&hex_text).ok(), Some(parsed));
        assert!(digest_from_hex("abcd").is_err());
    }
}
