use super::{
    CellError, CommitBatch, CommitOrigin, HostStore, Model, Receipt, SqlEngine, hash_json,
};
use crate::host::VerifiedSubmission;
use crate::link_lineage::WriterLinkContext;
use std::collections::BTreeSet;

pub(crate) struct WritePermit<'a>(&'a CommitBatch, u64, WriterLinkContext<'a>);

impl<'a> WritePermit<'a> {
    pub(crate) fn into_parts(self) -> (&'a CommitBatch, u64, WriterLinkContext<'a>) {
        (self.0, self.1, self.2)
    }
}

pub(super) enum Evidence {
    Submitted(VerifiedSubmission),
    Internal,
    #[cfg(test)]
    Fixture,
}

#[doc = r"```compile_fail,E0451
use norn_cell::store::{CheckedBatch, CommitBatch, FactWriteRow};
fn missing<T>() -> T { unreachable!() }
fn forge(raw: Vec<FactWriteRow>) -> CheckedBatch {
    CheckedBatch {
        ops: CommitBatch { writes: raw, ..Default::default() },
        base: 0,
        digest: String::new(),
        evidence: missing(),
        cleared: None,
        traversed: Default::default(),
    }
}
```"]
#[doc = r"```compile_fail,E0616
use norn_cell::store::CheckedBatch;
fn change(mut checked: CheckedBatch) {
    checked.ops.writes.clear();
}
```"]
#[must_use]
pub struct CheckedBatch {
    ops: CommitBatch,
    base: u64,
    digest: String,
    evidence: Evidence,
    cleared: Option<BTreeSet<String>>,
    traversed: BTreeSet<String>,
}

impl CheckedBatch {
    pub(super) fn verify(
        origin: CommitOrigin<'_>,
        submitted: &CommitBatch,
        ops: CommitBatch,
        base: u64,
        evidence: Evidence,
        traversed: BTreeSet<String>,
    ) -> Result<Self, CellError> {
        let host = matches!(origin, CommitOrigin::Host { .. });
        let retained = matches!(origin, CommitOrigin::Retained(_));
        let recordless = ops.writes.is_empty() && ops.links.is_empty() && ops.facts.is_empty();
        let permitted = match &evidence {
            Evidence::Submitted(proof) if host => {
                proof.validate(submitted, base)?;
                ops.writes == submitted.writes
                    && ops.links == submitted.links
                    && ops.facts == submitted.facts
                    && ops.effects == submitted.effects
                    && ops.idempotency_key == submitted.idempotency_key
                    && ops.world == submitted.world
                    && ops.scope == submitted.scope
            }
            Evidence::Submitted(_) => false,
            Evidence::Internal => retained || (!host && recordless),
            #[cfg(test)]
            Evidence::Fixture => matches!(origin, CommitOrigin::Current),
        };
        if !permitted {
            return Err(CellError::DefinitionSnapshotConflict);
        }
        let digest = hash_json(&ops)?;
        let cleared = match origin {
            CommitOrigin::Host { link_context, .. } => link_context.cleared_markings.cloned(),
            CommitOrigin::Current
            | CommitOrigin::Guest
            | CommitOrigin::Provisioning(..)
            | CommitOrigin::Retained(_) => None,
        };
        Ok(Self {
            ops,
            base,
            digest,
            evidence,
            cleared,
            traversed,
        })
    }

    pub(super) const fn operations(&self) -> &CommitBatch {
        &self.ops
    }

    pub(super) fn digest(&self) -> &str {
        &self.digest
    }

    pub(super) fn apply<E: SqlEngine>(
        self,
        store: &HostStore<E>,
        model: &Model,
        write: impl FnOnce(WritePermit<'_>) -> Result<Receipt, CellError>,
    ) -> Result<Receipt, CellError> {
        let seq = self
            .base
            .checked_add(1)
            .ok_or(CellError::OutOfRange("commit sequence"))?;
        let labels = WriterLinkContext {
            cleared_markings: self.cleared.as_ref(),
            extra_read_markings: self.traversed,
        };
        let receipt = write(WritePermit(&self.ops, seq, labels))?;
        let body = &receipt.body;
        if seq != body.commit_seq
            || body.request_hash != self.digest
            || body.idempotency_key != self.ops.idempotency_key
            || body.world != self.ops.world
        {
            return Err(CellError::DefinitionSnapshotConflict);
        }
        if let Evidence::Submitted(proof) = self.evidence {
            proof.check_receipt(body)?;
        }
        crate::invariant::check_commit(store, model, self.base, &receipt)?;
        Ok(receipt)
    }
}
