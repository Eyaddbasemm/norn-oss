#![deny(clippy::default_numeric_fallback)]
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct AnchorDigest {
    pub words: (u64, u64, u64, u64),
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ExternalAnchor {
    pub cell_hash: AnchorDigest,
    pub generation: u64,
    pub epoch: u64,
    pub commit_seq: u64,
    pub history_root: AnchorDigest,
    pub state_root: AnchorDigest,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct StoredPrefix {
    pub cell_hash: AnchorDigest,
    pub generation: u64,
    pub epoch: u64,
    pub head_epoch: u64,
    pub commit_seq: u64,
    pub anchor_prefix_history_root: AnchorDigest,
    pub anchor_prefix_state_root: AnchorDigest,
    pub head_history_root: AnchorDigest,
    pub head_state_root: AnchorDigest,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct SuffixStep {
    pub seq: u64,
    pub epoch: u64,
    pub prev_history_root: AnchorDigest,
    pub next_history_root: AnchorDigest,
    pub next_state_root: AnchorDigest,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct DurableCommit {
    pub cell_hash: AnchorDigest,
    pub generation: u64,
    pub epoch: u64,
    pub durable_commit_seq: u64,
    pub target_commit_seq: u64,
    pub history_root: AnchorDigest,
    pub state_root: AnchorDigest,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum OpenRefusal {
    CellHashMismatch,
    Rollback,
    GenerationRegression,
    EpochMismatch,
    EpochRegression,
    HistoryRootMismatch,
    StateRootMismatch,
    HeadEpochMismatch,
    HeadHistoryRootMismatch,
    HeadStateRootMismatch,
    SuffixGap,
    SuffixChainBreak,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum OpenVerdict {
    OpenFast {
        head_seq: u64,
        head_epoch: u64,
        head_history_root: AnchorDigest,
        head_state_root: AnchorDigest,
    },
    Refuse(OpenRefusal),
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum SuffixWalk {
    Reached {
        seq: u64,
        epoch: u64,
        history_root: AnchorDigest,
        state_root: AnchorDigest,
    },
    Refuse(OpenRefusal),
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum PublishRefusal {
    ZeroGeneration,
    StaleLeaseGeneration,
    CellHashMismatch,
    AheadOfDurableCommit,
    GenerationRegression,
    EpochRegression,
    CommitSeqRegression,
    Equivocation,
    HistoryFork,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, Hash))]
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum PublishVerdict {
    Publish(ExternalAnchor),
    Refuse(PublishRefusal),
}

#[cfg(verus_keep_ghost)]
verus! {
    pub(crate) closed spec fn is_open_fast(verdict: OpenVerdict) -> bool {
        match verdict {
            OpenVerdict::OpenFast { .. } => true,
            OpenVerdict::Refuse(_) => false,
        }
    }

    pub(crate) closed spec fn is_published(verdict: PublishVerdict) -> bool {
        match verdict {
            PublishVerdict::Publish(_) => true,
            PublishVerdict::Refuse(_) => false,
        }
    }

    pub(crate) closed spec fn expected_head_epoch(
        anchor: ExternalAnchor,
        suffix: Seq<SuffixStep>,
    ) -> u64 {
        if suffix.len() == 0 {
            anchor.epoch
        } else {
            suffix[suffix.len() - 1].epoch
        }
    }

    pub(crate) closed spec fn expected_head_history_root(
        anchor: ExternalAnchor,
        suffix: Seq<SuffixStep>,
    ) -> AnchorDigest {
        if suffix.len() == 0 {
            anchor.history_root
        } else {
            suffix[suffix.len() - 1].next_history_root
        }
    }

    pub(crate) closed spec fn expected_head_state_root(
        anchor: ExternalAnchor,
        suffix: Seq<SuffixStep>,
    ) -> AnchorDigest {
        if suffix.len() == 0 {
            anchor.state_root
        } else {
            suffix[suffix.len() - 1].next_state_root
        }
    }

    pub(crate) closed spec fn anchor_prefix_agrees(
        anchor: ExternalAnchor,
        stored: StoredPrefix,
    ) -> bool {
        stored.cell_hash == anchor.cell_hash
            && stored.generation >= anchor.generation
            && stored.commit_seq >= anchor.commit_seq
            && stored.epoch == anchor.epoch
            && stored.anchor_prefix_history_root == anchor.history_root
            && stored.anchor_prefix_state_root == anchor.state_root
    }

    pub(crate) closed spec fn suffix_prefix_valid(
        anchor: ExternalAnchor,
        suffix: Seq<SuffixStep>,
        limit: int,
    ) -> bool {
        forall |i: int| 0 <= i < limit ==> (
            (#[trigger] suffix[i]).seq as int == anchor.commit_seq as int + i + 1
                && (i == 0 ==> suffix[i].epoch >= anchor.epoch)
                && (i > 0 ==> suffix[i].epoch >= suffix[i - 1].epoch)
                && (i == 0 ==> suffix[i].prev_history_root == anchor.history_root)
                && (i > 0 ==> suffix[i].prev_history_root == suffix[i - 1].next_history_root)
        )
    }

    pub(crate) closed spec fn suffix_links_valid(
        anchor: ExternalAnchor,
        suffix: Seq<SuffixStep>,
    ) -> bool {
        suffix_prefix_valid(anchor, suffix, suffix.len() as int)
    }

    pub(crate) closed spec fn step_advance_admissible(
        step: SuffixStep,
        cur_seq: u64,
        cur_epoch: u64,
        cur_history_root: AnchorDigest,
        walk: SuffixWalk,
    ) -> bool {
        match walk {
            SuffixWalk::Reached {
                seq,
                epoch,
                history_root,
                state_root,
            } => cur_seq as int + 1 <= u64::MAX as int
                && seq as int == cur_seq as int + 1
                && step.seq == seq
                && step.epoch == epoch
                && epoch >= cur_epoch
                && step.prev_history_root == cur_history_root
                && history_root == step.next_history_root
                && state_root == step.next_state_root,
            SuffixWalk::Refuse(_) => cur_seq as int + 1 > u64::MAX as int
                || step.seq as int != cur_seq as int + 1
                || step.epoch < cur_epoch
                || step.prev_history_root != cur_history_root,
        }
    }

    pub(crate) closed spec fn suffix_chain_valid(
        anchor: ExternalAnchor,
        target_seq: u64,
        suffix: Seq<SuffixStep>,
        seq: u64,
        epoch: u64,
        history_root: AnchorDigest,
        state_root: AnchorDigest,
    ) -> bool {
        anchor.commit_seq as int + suffix.len() as int == target_seq as int
            && seq == target_seq
            && epoch >= anchor.epoch
            && suffix_links_valid(anchor, suffix)
            && epoch == expected_head_epoch(anchor, suffix)
            && history_root == expected_head_history_root(anchor, suffix)
            && state_root == expected_head_state_root(anchor, suffix)
    }

    pub(crate) closed spec fn suffix_inputs_valid(
        anchor: ExternalAnchor,
        target_seq: u64,
        suffix: Seq<SuffixStep>,
    ) -> bool {
        suffix_chain_valid(
            anchor,
            target_seq,
            suffix,
            target_seq,
            expected_head_epoch(anchor, suffix),
            expected_head_history_root(anchor, suffix),
            expected_head_state_root(anchor, suffix),
        )
    }

    pub(crate) closed spec fn suffix_walk_admissible(
        anchor: ExternalAnchor,
        target_seq: u64,
        suffix: Seq<SuffixStep>,
        walk: SuffixWalk,
    ) -> bool {
        match walk {
            SuffixWalk::Reached {
                seq,
                epoch,
                history_root,
                state_root,
            } => suffix_chain_valid(anchor, target_seq, suffix, seq, epoch, history_root, state_root),
            SuffixWalk::Refuse(_) => !suffix_inputs_valid(anchor, target_seq, suffix),
        }
    }

    pub(crate) closed spec fn anchored_chain_valid(
        anchor: ExternalAnchor,
        stored: StoredPrefix,
        suffix: Seq<SuffixStep>,
        head_seq: u64,
        head_epoch: u64,
        head_history_root: AnchorDigest,
        head_state_root: AnchorDigest,
    ) -> bool {
        anchor_prefix_agrees(anchor, stored)
            && suffix_chain_valid(
                anchor,
                stored.commit_seq,
                suffix,
                head_seq,
                head_epoch,
                head_history_root,
                head_state_root,
            )
            && stored.head_epoch == head_epoch
            && stored.head_history_root == head_history_root
            && stored.head_state_root == head_state_root
    }

    pub(crate) closed spec fn anchored_inputs_valid(
        anchor: ExternalAnchor,
        stored: StoredPrefix,
        suffix: Seq<SuffixStep>,
    ) -> bool {
        anchored_chain_valid(
            anchor,
            stored,
            suffix,
            stored.commit_seq,
            expected_head_epoch(anchor, suffix),
            expected_head_history_root(anchor, suffix),
            expected_head_state_root(anchor, suffix),
        )
    }

    pub(crate) closed spec fn open_admissible(
        anchor: ExternalAnchor,
        stored: StoredPrefix,
        suffix: Seq<SuffixStep>,
        verdict: OpenVerdict,
    ) -> bool {
        match verdict {
            OpenVerdict::OpenFast {
                head_seq,
                head_epoch,
                head_history_root,
                head_state_root,
            } => anchored_chain_valid(
                anchor,
                stored,
                suffix,
                head_seq,
                head_epoch,
                head_history_root,
                head_state_root,
            ),
            OpenVerdict::Refuse(reason) => {
                !anchored_inputs_valid(anchor, stored, suffix)
                    && (stored.cell_hash != anchor.cell_hash
                        ==> reason == OpenRefusal::CellHashMismatch)
                    && (stored.cell_hash == anchor.cell_hash
                        && stored.generation < anchor.generation
                        ==> reason == OpenRefusal::GenerationRegression)
                    && (stored.cell_hash == anchor.cell_hash
                        && stored.generation >= anchor.generation
                        && stored.commit_seq < anchor.commit_seq
                        ==> reason == OpenRefusal::Rollback)
                    && (stored.cell_hash == anchor.cell_hash
                        && stored.generation >= anchor.generation
                        && stored.commit_seq >= anchor.commit_seq
                        && stored.epoch != anchor.epoch
                        ==> reason == OpenRefusal::EpochMismatch)
                    && (stored.cell_hash == anchor.cell_hash
                        && stored.generation >= anchor.generation
                        && stored.commit_seq >= anchor.commit_seq
                        && stored.epoch == anchor.epoch
                        && stored.anchor_prefix_history_root != anchor.history_root
                        ==> reason == OpenRefusal::HistoryRootMismatch)
                    && (stored.cell_hash == anchor.cell_hash
                        && stored.generation >= anchor.generation
                        && stored.commit_seq >= anchor.commit_seq
                        && stored.epoch == anchor.epoch
                        && stored.anchor_prefix_history_root == anchor.history_root
                        && stored.anchor_prefix_state_root != anchor.state_root
                        ==> reason == OpenRefusal::StateRootMismatch)
                    && (anchor_prefix_agrees(anchor, stored)
                        && suffix_inputs_valid(anchor, stored.commit_seq, suffix)
                        && stored.head_epoch != expected_head_epoch(anchor, suffix)
                        ==> reason == OpenRefusal::HeadEpochMismatch)
                    && (anchor_prefix_agrees(anchor, stored)
                        && suffix_inputs_valid(anchor, stored.commit_seq, suffix)
                        && stored.head_epoch == expected_head_epoch(anchor, suffix)
                        && stored.head_history_root != expected_head_history_root(anchor, suffix)
                        ==> reason == OpenRefusal::HeadHistoryRootMismatch)
                    && (anchor_prefix_agrees(anchor, stored)
                        && suffix_inputs_valid(anchor, stored.commit_seq, suffix)
                        && stored.head_epoch == expected_head_epoch(anchor, suffix)
                        && stored.head_history_root == expected_head_history_root(anchor, suffix)
                        && stored.head_state_root != expected_head_state_root(anchor, suffix)
                        ==> reason == OpenRefusal::HeadStateRootMismatch)
            }
        }
    }

    pub(crate) closed spec fn lex_monotone(prev: ExternalAnchor, next: ExternalAnchor) -> bool {
        next.generation > prev.generation
            || (next.generation == prev.generation && next.commit_seq >= prev.commit_seq)
    }

    pub(crate) closed spec fn candidate_anchor(
        durable: DurableCommit,
        active_lease_generation: u64,
    ) -> ExternalAnchor {
        ExternalAnchor {
            cell_hash: durable.cell_hash,
            generation: active_lease_generation,
            epoch: durable.epoch,
            commit_seq: durable.target_commit_seq,
            history_root: durable.history_root,
            state_root: durable.state_root,
        }
    }

    pub(crate) closed spec fn publish_valid(
        prev: Option<ExternalAnchor>,
        durable: DurableCommit,
        suffix_from_prior: Seq<SuffixStep>,
        active_lease_generation: u64,
        published: ExternalAnchor,
    ) -> bool {
        active_lease_generation > 0_u64
            && durable.generation > 0_u64
            && durable.generation == active_lease_generation
            && durable.target_commit_seq <= durable.durable_commit_seq
            && published == candidate_anchor(durable, active_lease_generation)
            && match prev {
                None => true,
                Some(prior) => {
                    prior.cell_hash == durable.cell_hash
                        && active_lease_generation >= prior.generation
                        && durable.epoch >= prior.epoch
                        && durable.target_commit_seq >= prior.commit_seq
                        && suffix_chain_valid(
                            prior,
                            durable.target_commit_seq,
                            suffix_from_prior,
                            durable.target_commit_seq,
                            durable.epoch,
                            durable.history_root,
                            durable.state_root,
                        )
                }
            }
    }

    pub(crate) closed spec fn publish_admissible(
        prev: Option<ExternalAnchor>,
        durable: DurableCommit,
        suffix_from_prior: Seq<SuffixStep>,
        active_lease_generation: u64,
        verdict: PublishVerdict,
    ) -> bool {
        match verdict {
            PublishVerdict::Publish(published) => {
                publish_valid(prev, durable, suffix_from_prior, active_lease_generation, published)
            }
            PublishVerdict::Refuse(reason) => {
                !publish_valid(
                    prev,
                    durable,
                    suffix_from_prior,
                    active_lease_generation,
                    candidate_anchor(durable, active_lease_generation),
                )
                    && ((active_lease_generation == 0_u64 || durable.generation == 0_u64)
                        ==> reason == PublishRefusal::ZeroGeneration)
                    && (active_lease_generation > 0_u64
                        && durable.generation > 0_u64
                        && durable.generation != active_lease_generation
                        ==> reason == PublishRefusal::StaleLeaseGeneration)
                    && (active_lease_generation > 0_u64
                        && durable.generation == active_lease_generation
                        && durable.target_commit_seq > durable.durable_commit_seq
                        ==> reason == PublishRefusal::AheadOfDurableCommit)
                    && (active_lease_generation > 0_u64
                        && durable.generation == active_lease_generation
                        && durable.target_commit_seq <= durable.durable_commit_seq
                        && match prev {
                            Some(prior) => {
                                prior.cell_hash == durable.cell_hash
                                    && active_lease_generation >= prior.generation
                                    && durable.epoch >= prior.epoch
                                    && durable.target_commit_seq > prior.commit_seq
                                    && !suffix_chain_valid(
                                        prior,
                                        durable.target_commit_seq,
                                        suffix_from_prior,
                                        durable.target_commit_seq,
                                        durable.epoch,
                                        durable.history_root,
                                        durable.state_root,
                                    )
                            }
                            None => false,
                        }
                        ==> reason == PublishRefusal::HistoryFork)
            }
        }
    }

    pub(crate) proof fn open_refuses_rollback(
        anchor: ExternalAnchor,
        stored: StoredPrefix,
        suffix: Seq<SuffixStep>,
        verdict: OpenVerdict,
    )
        requires
            open_admissible(anchor, stored, suffix, verdict),
            stored.commit_seq < anchor.commit_seq,
        ensures
            !is_open_fast(verdict),
            (stored.cell_hash == anchor.cell_hash && stored.generation >= anchor.generation)
                ==> verdict == OpenVerdict::Refuse(OpenRefusal::Rollback),
    {}

    pub(crate) proof fn open_refuses_tampered_materialized_state(
        anchor: ExternalAnchor,
        stored: StoredPrefix,
        suffix: Seq<SuffixStep>,
        verdict: OpenVerdict,
    )
        requires
            open_admissible(anchor, stored, suffix, verdict),
            stored.anchor_prefix_state_root != anchor.state_root,
        ensures
            !is_open_fast(verdict),
            (stored.cell_hash == anchor.cell_hash
                && stored.generation >= anchor.generation
                && stored.commit_seq >= anchor.commit_seq
                && stored.epoch == anchor.epoch
                && stored.anchor_prefix_history_root == anchor.history_root)
                ==> verdict == OpenVerdict::Refuse(OpenRefusal::StateRootMismatch),
    {}

    pub(crate) proof fn open_refuses_tampered_head_after_suffix(
        anchor: ExternalAnchor,
        stored: StoredPrefix,
        suffix: Seq<SuffixStep>,
        verdict: OpenVerdict,
    )
        requires
            open_admissible(anchor, stored, suffix, verdict),
            stored.head_state_root != expected_head_state_root(anchor, suffix)
                || stored.head_history_root != expected_head_history_root(anchor, suffix)
                || stored.head_epoch != expected_head_epoch(anchor, suffix),
        ensures
            !is_open_fast(verdict),
            (anchor_prefix_agrees(anchor, stored)
                && suffix_inputs_valid(anchor, stored.commit_seq, suffix)
                && stored.head_epoch == expected_head_epoch(anchor, suffix)
                && stored.head_history_root == expected_head_history_root(anchor, suffix)
                && stored.head_state_root != expected_head_state_root(anchor, suffix))
                ==> verdict == OpenVerdict::Refuse(OpenRefusal::HeadStateRootMismatch),
            (anchor_prefix_agrees(anchor, stored)
                && suffix_inputs_valid(anchor, stored.commit_seq, suffix)
                && stored.head_epoch == expected_head_epoch(anchor, suffix)
                && stored.head_history_root != expected_head_history_root(anchor, suffix))
                ==> verdict == OpenVerdict::Refuse(OpenRefusal::HeadHistoryRootMismatch),
    {}

    pub(crate) proof fn open_refuses_generation_regression(
        anchor: ExternalAnchor,
        stored: StoredPrefix,
        suffix: Seq<SuffixStep>,
        verdict: OpenVerdict,
    )
        requires
            open_admissible(anchor, stored, suffix, verdict),
            stored.generation < anchor.generation,
        ensures
            !is_open_fast(verdict),
            stored.cell_hash == anchor.cell_hash
                ==> verdict == OpenVerdict::Refuse(OpenRefusal::GenerationRegression),
    {}

    pub(crate) proof fn open_fast_soundness(
        anchor: ExternalAnchor,
        stored: StoredPrefix,
        suffix: Seq<SuffixStep>,
        verdict: OpenVerdict,
        head_seq: u64,
        head_epoch: u64,
        head_history_root: AnchorDigest,
        head_state_root: AnchorDigest,
        other_seq: u64,
        other_epoch: u64,
        other_history_root: AnchorDigest,
        other_state_root: AnchorDigest,
    )
        requires
            open_admissible(anchor, stored, suffix, verdict),
            verdict == (OpenVerdict::OpenFast {
                head_seq,
                head_epoch,
                head_history_root,
                head_state_root,
            }),
        ensures
            anchor_prefix_agrees(anchor, stored),
            head_seq == stored.commit_seq,
            head_epoch == stored.head_epoch,
            head_epoch >= anchor.epoch,
            head_history_root == stored.head_history_root,
            head_state_root == stored.head_state_root,
            anchor.commit_seq as int + suffix.len() as int == head_seq as int,
            suffix_links_valid(anchor, suffix),
            head_epoch == expected_head_epoch(anchor, suffix),
            head_history_root == expected_head_history_root(anchor, suffix),
            head_state_root == expected_head_state_root(anchor, suffix),
            anchored_chain_valid(
                anchor,
                stored,
                suffix,
                other_seq,
                other_epoch,
                other_history_root,
                other_state_root,
            ) ==> (other_seq == head_seq
                && other_epoch == head_epoch
                && other_history_root == head_history_root
                && other_state_root == head_state_root),
    {}

    pub(crate) proof fn suffix_extension_soundness(
        anchor: ExternalAnchor,
        stored: StoredPrefix,
        next_stored: StoredPrefix,
        suffix: Seq<SuffixStep>,
        step: SuffixStep,
        head_seq: u64,
        head_epoch: u64,
        head_history_root: AnchorDigest,
        head_state_root: AnchorDigest,
    )
        requires
            anchored_chain_valid(
                anchor,
                stored,
                suffix,
                head_seq,
                head_epoch,
                head_history_root,
                head_state_root,
            ),
            next_stored.cell_hash == stored.cell_hash,
            next_stored.generation == stored.generation,
            next_stored.epoch == stored.epoch,
            next_stored.head_epoch == step.epoch,
            next_stored.commit_seq == step.seq,
            next_stored.anchor_prefix_history_root == stored.anchor_prefix_history_root,
            next_stored.anchor_prefix_state_root == stored.anchor_prefix_state_root,
            next_stored.head_history_root == step.next_history_root,
            next_stored.head_state_root == step.next_state_root,
            step.seq as int == head_seq as int + 1,
            step.epoch >= head_epoch,
            step.prev_history_root == head_history_root,
        ensures
            anchored_chain_valid(
                anchor,
                next_stored,
                suffix.push(step),
                step.seq,
                step.epoch,
                step.next_history_root,
                step.next_state_root,
            ),
    {
        let extended = suffix.push(step);
        assert(extended.len() == suffix.len() + 1);
        assert(extended[extended.len() - 1] == step);
        assert forall |i: int| 0 <= i < extended.len() implies (
            (#[trigger] extended[i]).seq as int == anchor.commit_seq as int + i + 1
                && (i == 0 ==> extended[i].epoch >= anchor.epoch)
                && (i > 0 ==> extended[i].epoch >= extended[i - 1].epoch)
                && (i == 0 ==> extended[i].prev_history_root == anchor.history_root)
                && (i > 0 ==> extended[i].prev_history_root == extended[i - 1].next_history_root)
        ) by {
            if i < suffix.len() {
                assert(extended[i] == suffix[i]);
                if i > 0 {
                    assert(extended[i - 1] == suffix[i - 1]);
                }
            } else {
                assert(i == suffix.len());
                assert(extended[i] == step);
                if i == 0 {
                    assert(suffix.len() == 0);
                    assert(head_epoch == anchor.epoch);
                    assert(head_history_root == anchor.history_root);
                } else {
                    assert(extended[i - 1] == suffix[suffix.len() - 1]);
                    assert(head_epoch == suffix[suffix.len() - 1].epoch);
                    assert(head_history_root == suffix[suffix.len() - 1].next_history_root);
                }
            }
        };
    }

    pub(crate) proof fn open_refuses_suffix_break(
        anchor: ExternalAnchor,
        stored: StoredPrefix,
        suffix: Seq<SuffixStep>,
        verdict: OpenVerdict,
        bad_idx: int,
    )
        requires
            open_admissible(anchor, stored, suffix, verdict),
            0 <= bad_idx < suffix.len(),
            suffix[bad_idx].seq as int != anchor.commit_seq as int + bad_idx + 1
                || (bad_idx == 0 && suffix[bad_idx].epoch < anchor.epoch)
                || (bad_idx > 0 && suffix[bad_idx].epoch < suffix[bad_idx - 1].epoch)
                || (bad_idx == 0 && suffix[bad_idx].prev_history_root != anchor.history_root)
                || (bad_idx > 0
                    && suffix[bad_idx].prev_history_root != suffix[bad_idx - 1].next_history_root),
        ensures
            !is_open_fast(verdict),
    {
        if is_open_fast(verdict) {
            assert(suffix_links_valid(anchor, suffix));
            assert(suffix[bad_idx].seq as int == anchor.commit_seq as int + bad_idx + 1);
            if bad_idx == 0 {
                assert(suffix[bad_idx].epoch >= anchor.epoch);
                assert(suffix[bad_idx].prev_history_root == anchor.history_root);
            } else {
                assert(suffix[bad_idx].epoch >= suffix[bad_idx - 1].epoch);
                assert(suffix[bad_idx].prev_history_root == suffix[bad_idx - 1].next_history_root);
            }
        }
    }

    pub(crate) proof fn publish_monotonicity(
        prev: ExternalAnchor,
        durable: DurableCommit,
        suffix_from_prior: Seq<SuffixStep>,
        active_lease_generation: u64,
        published: ExternalAnchor,
    )
        requires
            publish_admissible(
                Some(prev),
                durable,
                suffix_from_prior,
                active_lease_generation,
                PublishVerdict::Publish(published),
            ),
        ensures
            lex_monotone(prev, published),
            published.generation >= prev.generation,
            published.generation == active_lease_generation,
            published.commit_seq >= prev.commit_seq,
            published.epoch >= prev.epoch,
            published.cell_hash == prev.cell_hash,
            suffix_chain_valid(
                prev,
                published.commit_seq,
                suffix_from_prior,
                published.commit_seq,
                published.epoch,
                published.history_root,
                published.state_root,
            ),
            published.commit_seq == prev.commit_seq
                ==> (suffix_from_prior.len() == 0
                    && published.epoch == prev.epoch
                    && published.history_root == prev.history_root
                    && published.state_root == prev.state_root),
    {}

    pub(crate) proof fn publish_never_ahead_of_durable_commit(
        prev: Option<ExternalAnchor>,
        durable: DurableCommit,
        suffix_from_prior: Seq<SuffixStep>,
        active_lease_generation: u64,
        verdict: PublishVerdict,
    )
        requires
            publish_admissible(prev, durable, suffix_from_prior, active_lease_generation, verdict),
        ensures
            durable.target_commit_seq > durable.durable_commit_seq ==> !is_published(verdict),
            match verdict {
                PublishVerdict::Publish(published) =>
                    published.commit_seq <= durable.durable_commit_seq
                        && published.history_root == durable.history_root
                        && published.state_root == durable.state_root
                        && published.generation == active_lease_generation
                        && published.generation > 0_u64,
                PublishVerdict::Refuse(_) => true,
            },
    {}

    pub(crate) proof fn publish_refuses_stale_lease_and_history_fork(
        prev: Option<ExternalAnchor>,
        durable: DurableCommit,
        suffix_from_prior: Seq<SuffixStep>,
        active_lease_generation: u64,
        verdict: PublishVerdict,
    )
        requires
            publish_admissible(prev, durable, suffix_from_prior, active_lease_generation, verdict),
        ensures
            durable.generation != active_lease_generation ==> !is_published(verdict),
            (active_lease_generation > 0_u64
                && durable.generation > 0_u64
                && durable.generation != active_lease_generation)
                ==> verdict == PublishVerdict::Refuse(PublishRefusal::StaleLeaseGeneration),
            match prev {
                Some(prior) => !suffix_chain_valid(
                    prior,
                    durable.target_commit_seq,
                    suffix_from_prior,
                    durable.target_commit_seq,
                    durable.epoch,
                    durable.history_root,
                    durable.state_root,
                ) ==> !is_published(verdict),
                None => true,
            },
    {}

    proof fn step_preserves_suffix_prefix(
        anchor: ExternalAnchor,
        suffix: Seq<SuffixStep>,
        idx: int,
    )
        requires
            0 <= idx < suffix.len(),
            suffix_prefix_valid(anchor, suffix, idx),
            suffix[idx].seq as int == anchor.commit_seq as int + idx + 1,
            idx == 0 ==> (suffix[0].epoch >= anchor.epoch
                && suffix[0].prev_history_root == anchor.history_root),
            idx > 0 ==> (suffix[idx].epoch >= suffix[idx - 1].epoch
                && suffix[idx].prev_history_root == suffix[idx - 1].next_history_root),
        ensures
            suffix_prefix_valid(anchor, suffix, idx + 1),
    {
        assert forall |i: int| 0 <= i < idx + 1 implies (
            (#[trigger] suffix[i]).seq as int == anchor.commit_seq as int + i + 1
                && (i == 0 ==> suffix[i].epoch >= anchor.epoch)
                && (i > 0 ==> suffix[i].epoch >= suffix[i - 1].epoch)
                && (i == 0 ==> suffix[i].prev_history_root == anchor.history_root)
                && (i > 0 ==> suffix[i].prev_history_root == suffix[i - 1].next_history_root)
        ) by {
            if i == idx {
                assert(suffix[i] == suffix[idx]);
            }
        };
    }

    proof fn failing_step_invalidates_suffix(
        anchor: ExternalAnchor,
        target_seq: u64,
        suffix: Seq<SuffixStep>,
        idx: int,
        cur_seq: u64,
        cur_epoch: u64,
        cur_history_root: AnchorDigest,
    )
        requires
            0 <= idx < suffix.len(),
            cur_seq as int == anchor.commit_seq as int + idx,
            idx == 0 ==> (cur_epoch == anchor.epoch && cur_history_root == anchor.history_root),
            idx > 0 ==> (cur_epoch == suffix[idx - 1].epoch
                && cur_history_root == suffix[idx - 1].next_history_root),
            cur_seq as int + 1 > u64::MAX as int
                || suffix[idx].seq as int != cur_seq as int + 1
                || suffix[idx].epoch < cur_epoch
                || suffix[idx].prev_history_root != cur_history_root,
        ensures
            !suffix_inputs_valid(anchor, target_seq, suffix),
    {
        if suffix_inputs_valid(anchor, target_seq, suffix) {
            assert(suffix[idx].seq as int == anchor.commit_seq as int + idx + 1);
            if cur_seq as int + 1 > u64::MAX as int {
                assert(anchor.commit_seq as int + suffix.len() as int > target_seq as int);
            } else if idx == 0 {
                assert(suffix[0].epoch >= anchor.epoch);
                assert(suffix[0].prev_history_root == anchor.history_root);
            } else {
                assert(suffix[idx].epoch >= suffix[idx - 1].epoch);
                assert(suffix[idx].prev_history_root == suffix[idx - 1].next_history_root);
            }
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == (*left == *right),
))]
const fn same_digest(left: &AnchorDigest, right: &AnchorDigest) -> bool {
    left.words.0 == right.words.0
        && left.words.1 == right.words.1
        && left.words.2 == right.words.2
        && left.words.3 == right.words.3
}

#[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
    step_advance_admissible(*step, cur_seq, cur_epoch, *cur_history_root, result),
))]
const fn advance_suffix_step(
    step: &SuffixStep,
    cur_seq: u64,
    cur_epoch: u64,
    cur_history_root: &AnchorDigest,
) -> SuffixWalk {
    let Some(expected_seq) = cur_seq.checked_add(1_u64) else {
        return SuffixWalk::Refuse(OpenRefusal::SuffixGap);
    };
    if step.seq != expected_seq {
        return SuffixWalk::Refuse(OpenRefusal::SuffixGap);
    }
    if step.epoch < cur_epoch {
        return SuffixWalk::Refuse(OpenRefusal::EpochRegression);
    }
    if !same_digest(&step.prev_history_root, cur_history_root) {
        return SuffixWalk::Refuse(OpenRefusal::SuffixChainBreak);
    }
    SuffixWalk::Reached {
        seq: step.seq,
        epoch: step.epoch,
        history_root: step.next_history_root,
        state_root: step.next_state_root,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
    suffix_walk_admissible(*anchor, target_seq, suffix_steps@, result),
))]
fn verify_suffix_chain(
    anchor: &ExternalAnchor,
    target_seq: u64,
    suffix_steps: &[SuffixStep],
) -> SuffixWalk {
    let mut cur_seq: u64 = anchor.commit_seq;
    let mut cur_epoch: u64 = anchor.epoch;
    let mut cur_history_root: AnchorDigest = anchor.history_root;
    let mut cur_state_root: AnchorDigest = anchor.state_root;
    let mut index: usize = 0_usize;

    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            index <= suffix_steps@.len(),
            cur_seq as int == anchor.commit_seq as int + index as int,
            cur_epoch >= anchor.epoch,
            index == 0 ==> (cur_epoch == anchor.epoch
                && cur_history_root == anchor.history_root
                && cur_state_root == anchor.state_root),
            index > 0 ==> (cur_epoch == suffix_steps@[index as int - 1].epoch
                && cur_history_root == suffix_steps@[index as int - 1].next_history_root
                && cur_state_root == suffix_steps@[index as int - 1].next_state_root),
            suffix_prefix_valid(*anchor, suffix_steps@, index as int),
        decreases suffix_steps.len() - index,
    ))]
    while index < suffix_steps.len() {
        let Some(step) = suffix_steps.get(index) else {
            return SuffixWalk::Refuse(OpenRefusal::SuffixGap);
        };
        match advance_suffix_step(step, cur_seq, cur_epoch, &cur_history_root) {
            SuffixWalk::Reached {
                seq,
                epoch,
                history_root,
                state_root,
            } => {
                #[cfg(verus_keep_ghost)]
                proof! {
                    step_preserves_suffix_prefix(*anchor, suffix_steps@, index as int);
                }
                cur_seq = seq;
                cur_epoch = epoch;
                cur_history_root = history_root;
                cur_state_root = state_root;
                index = index.saturating_add(1_usize);
            }
            SuffixWalk::Refuse(reason) => {
                #[cfg(verus_keep_ghost)]
                proof! {
                    failing_step_invalidates_suffix(
                        *anchor,
                        target_seq,
                        suffix_steps@,
                        index as int,
                        cur_seq,
                        cur_epoch,
                        cur_history_root,
                    );
                }
                return SuffixWalk::Refuse(reason);
            }
        }
    }

    if cur_seq != target_seq {
        return SuffixWalk::Refuse(OpenRefusal::SuffixGap);
    }

    SuffixWalk::Reached {
        seq: cur_seq,
        epoch: cur_epoch,
        history_root: cur_history_root,
        state_root: cur_state_root,
    }
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
    open_admissible(*anchor, *stored, suffix_steps@, result),
))]
pub(crate) fn decide_anchored_open(
    anchor: &ExternalAnchor,
    stored: &StoredPrefix,
    suffix_steps: &[SuffixStep],
) -> OpenVerdict {
    if !same_digest(&stored.cell_hash, &anchor.cell_hash) {
        return OpenVerdict::Refuse(OpenRefusal::CellHashMismatch);
    }
    if stored.generation < anchor.generation {
        return OpenVerdict::Refuse(OpenRefusal::GenerationRegression);
    }
    if stored.commit_seq < anchor.commit_seq {
        return OpenVerdict::Refuse(OpenRefusal::Rollback);
    }
    if stored.epoch != anchor.epoch {
        return OpenVerdict::Refuse(OpenRefusal::EpochMismatch);
    }
    if !same_digest(&stored.anchor_prefix_history_root, &anchor.history_root) {
        return OpenVerdict::Refuse(OpenRefusal::HistoryRootMismatch);
    }
    if !same_digest(&stored.anchor_prefix_state_root, &anchor.state_root) {
        return OpenVerdict::Refuse(OpenRefusal::StateRootMismatch);
    }

    let (head_seq, head_epoch, head_history_root, head_state_root) =
        match verify_suffix_chain(anchor, stored.commit_seq, suffix_steps) {
            SuffixWalk::Reached {
                seq,
                epoch,
                history_root,
                state_root,
            } => (seq, epoch, history_root, state_root),
            SuffixWalk::Refuse(reason) => return OpenVerdict::Refuse(reason),
        };

    if stored.head_epoch != head_epoch {
        return OpenVerdict::Refuse(OpenRefusal::HeadEpochMismatch);
    }
    if !same_digest(&stored.head_history_root, &head_history_root) {
        return OpenVerdict::Refuse(OpenRefusal::HeadHistoryRootMismatch);
    }
    if !same_digest(&stored.head_state_root, &head_state_root) {
        return OpenVerdict::Refuse(OpenRefusal::HeadStateRootMismatch);
    }

    OpenVerdict::OpenFast {
        head_seq,
        head_epoch,
        head_history_root,
        head_state_root,
    }
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
    publish_admissible(
        match prev_anchor {
            Some(prior) => Some(*prior),
            None => None,
        },
        *durable_commit,
        suffix_from_prior@,
        active_lease_generation,
        result,
    ),
))]
pub(crate) fn decide_anchor_publish(
    prev_anchor: Option<&ExternalAnchor>,
    durable_commit: &DurableCommit,
    suffix_from_prior: &[SuffixStep],
    active_lease_generation: u64,
) -> PublishVerdict {
    if active_lease_generation == 0_u64 || durable_commit.generation == 0_u64 {
        return PublishVerdict::Refuse(PublishRefusal::ZeroGeneration);
    }
    if durable_commit.generation != active_lease_generation {
        return PublishVerdict::Refuse(PublishRefusal::StaleLeaseGeneration);
    }
    if durable_commit.target_commit_seq > durable_commit.durable_commit_seq {
        return PublishVerdict::Refuse(PublishRefusal::AheadOfDurableCommit);
    }
    if let Some(prior) = prev_anchor {
        if !same_digest(&durable_commit.cell_hash, &prior.cell_hash) {
            return PublishVerdict::Refuse(PublishRefusal::CellHashMismatch);
        }
        if active_lease_generation < prior.generation {
            return PublishVerdict::Refuse(PublishRefusal::GenerationRegression);
        }
        if durable_commit.epoch < prior.epoch {
            return PublishVerdict::Refuse(PublishRefusal::EpochRegression);
        }
        if durable_commit.target_commit_seq < prior.commit_seq {
            return PublishVerdict::Refuse(PublishRefusal::CommitSeqRegression);
        }
        if durable_commit.target_commit_seq == prior.commit_seq {
            if !suffix_from_prior.is_empty() {
                return PublishVerdict::Refuse(PublishRefusal::HistoryFork);
            }
            if durable_commit.epoch != prior.epoch
                || !same_digest(&durable_commit.history_root, &prior.history_root)
                || !same_digest(&durable_commit.state_root, &prior.state_root)
            {
                return PublishVerdict::Refuse(PublishRefusal::Equivocation);
            }
        } else {
            match verify_suffix_chain(prior, durable_commit.target_commit_seq, suffix_from_prior) {
                SuffixWalk::Reached {
                    seq,
                    epoch,
                    history_root,
                    state_root,
                } => {
                    if seq != durable_commit.target_commit_seq
                        || epoch != durable_commit.epoch
                        || !same_digest(&history_root, &durable_commit.history_root)
                        || !same_digest(&state_root, &durable_commit.state_root)
                    {
                        return PublishVerdict::Refuse(PublishRefusal::HistoryFork);
                    }
                }
                SuffixWalk::Refuse(_) => {
                    return PublishVerdict::Refuse(PublishRefusal::HistoryFork);
                }
            }
        }
    }

    PublishVerdict::Publish(ExternalAnchor {
        cell_hash: durable_commit.cell_hash,
        generation: active_lease_generation,
        epoch: durable_commit.epoch,
        commit_seq: durable_commit.target_commit_seq,
        history_root: durable_commit.history_root,
        state_root: durable_commit.state_root,
    })
}
