#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]

#[path = "../../crates/norn-cell/src/store/decision.rs"]
mod decision;

use decision::{Route, route};
use vstd::prelude::*;

verus! {
    type RecordKey = nat;
    type IdemKey = Seq<u8>;
    type PayloadDigest = Seq<u8>;
    type Receipt = (nat, IdemKey, PayloadDigest);
    type VersionedRecord = (nat, int, nat);
    type ReplayLog = IMap<IdemKey, (PayloadDigest, Receipt)>;

    struct AbstractStore {
        records: IMap<RecordKey, VersionedRecord>,
        replay_log: ReplayLog,
        current_version: nat,
    }

    struct BatchOp {
        key: RecordKey,
        value: int,
        label: nat,
    }

    struct CheckedBatch {
        ops: Seq<BatchOp>,
        base: nat,
        key: IdemKey,
        digest: PayloadDigest,
        clearance: nat,
    }

    enum ResultCode {
        Applied(Receipt),
        Replayed(Receipt),
        Conflict,
        Failed,
    }

    spec fn valid(s: AbstractStore) -> bool {
        &&& s.records.dom().finite()
        &&& s.replay_log.dom().finite()
        &&& forall |k: RecordKey| s.records.dom().contains(k) ==>
            0 < s.records[k].0 <= s.current_version && s.records[k].1 >= 0 && s.records[k].2 <= 7
        &&& forall |k: IdemKey| s.replay_log.dom().contains(k) ==>
            k.len() > 0 && s.replay_log[k].0.len() == 32
            && 0 < s.replay_log[k].1.0 <= s.current_version
            && s.replay_log[k].1.1 == k && s.replay_log[k].1.2 == s.replay_log[k].0
    }

    spec fn admitted(b: CheckedBatch) -> bool {
        &&& b.ops.len() > 0 && b.key.len() > 0 && b.digest.len() == 32 && b.clearance <= 7
        &&& forall |i: int| 0 <= i < b.ops.len() ==>
            b.ops[i].value >= 0 && b.ops[i].label <= b.clearance
        &&& forall |i: int, j: int| 0 <= i < j < b.ops.len() ==> b.ops[i].key != b.ops[j].key
    }

    spec fn touched(ops: Seq<BatchOp>, k: RecordKey) -> bool {
        exists |i: int| 0 <= i < ops.len() && ops[i].key == k
    }

    spec fn apply_all(s: AbstractStore, b: CheckedBatch) -> AbstractStore {
        let v = s.current_version + 1;
        AbstractStore {
            current_version: v,
            records: IMap::new(
                |k: RecordKey| s.records.dom().contains(k) || touched(b.ops, k),
                |k: RecordKey| if touched(b.ops, k) {
                    let i = choose |i: int| 0 <= i < b.ops.len() && b.ops[i].key == k;
                    (v, b.ops[i].value, b.ops[i].label)
                } else { s.records[k] },
            ),
            replay_log: s.replay_log.insert(b.key, (b.digest, (v, b.key, b.digest))),
        }
    }

    spec fn stage(rows: IMap<RecordKey, VersionedRecord>, ops: Seq<BatchOp>, v: nat)
        -> IMap<RecordKey, VersionedRecord>
        decreases ops.len(),
    {
        if ops.len() == 0 { rows } else {
            let op = ops[0];
            stage(rows.insert(op.key, (v, op.value, op.label)), ops.drop_first(), v)
        }
    }

    spec fn transaction(s: AbstractStore, b: CheckedBatch, fault: Option<nat>)
        -> (AbstractStore, ResultCode)
    {
        let prior = if s.replay_log.dom().contains(b.key) { Some(s.replay_log[b.key]) } else { None };
        match route(prior, b.digest, b.base, s.current_version) {
            Route::Reuse(r) => (s, ResultCode::Replayed(r)),
            Route::Conflict => (s, ResultCode::Conflict),
            Route::Stage => {
                let v = s.current_version + 1;
                let n = match fault { Some(i) => i, None => b.ops.len() };
                let staged = stage(s.records, b.ops.take(n as int), v);
                if fault.is_some() {
                    (s, ResultCode::Failed)
                } else {
                    let r = (v, b.key, b.digest);
                    (AbstractStore {
                        records: staged,
                        current_version: v,
                        replay_log: s.replay_log.insert(b.key, (b.digest, r)),
                    }, ResultCode::Applied(r))
                }
            }
        }
    }

    #[verifier::verify]
    proof fn atomicity(s: AbstractStore, b: CheckedBatch, fault: Option<nat>)
        requires valid(s), admitted(b), !s.replay_log.dom().contains(b.key),
            match fault { Some(i) => i <= b.ops.len(), None => true },
        ensures ({
            let (post, result) = transaction(s, b, fault);
            &&& valid(post)
            &&& if b.base == s.current_version && fault.is_none() {
                &&& post == apply_all(s, b)
                &&& result == ResultCode::Applied((s.current_version + 1, b.key, b.digest))
                &&& forall |i: int| 0 <= i < b.ops.len() ==>
                    post.records.dom().contains(b.ops[i].key)
                    && post.records[b.ops[i].key] == (s.current_version + 1, b.ops[i].value, b.ops[i].label)
            } else {
                post == s && result == (if b.base == s.current_version { ResultCode::Failed } else { ResultCode::Conflict })
            }
        }),
    {
        admit();
    }

    #[verifier::verify]
    proof fn exactly_once(s: AbstractStore, b: CheckedBatch, fault: Option<nat>)
        requires s.replay_log.dom().contains(b.key),
        ensures transaction(s, b, fault).0 == s,
            transaction(s, b, fault).1 == (if s.replay_log[b.key].0 == b.digest {
                ResultCode::Replayed(s.replay_log[b.key].1)
            } else { ResultCode::Conflict }),
    {
        admit();
    }

    #[verifier::verify]
    proof fn stale_cas(s: AbstractStore, b: CheckedBatch, fault: Option<nat>)
        requires !s.replay_log.dom().contains(b.key), b.base != s.current_version,
        ensures transaction(s, b, fault) == (s, ResultCode::Conflict),
    {
        admit();
    }

    spec fn initial() -> AbstractStore {
        AbstractStore { records: IMap::empty(), replay_log: IMap::empty(), current_version: 0 }
    }

    spec fn example(v: nat, id: u8) -> CheckedBatch {
        CheckedBatch {
            base: v, key: seq![id], digest: Seq::new(32, |i: int| id), clearance: 2,
            ops: seq![BatchOp { key: 1, value: 40 + v as int, label: 1 },
                      BatchOp { key: 2, value: 60 - v as int, label: 2 }],
        }
    }

    #[verifier::verify]
    proof fn multi_write()
        ensures valid(initial()), admitted(example(0, 1)),
            transaction(initial(), example(0, 1), None).0 == apply_all(initial(), example(0, 1)),
            transaction(initial(), example(0, 1), None).1 == ResultCode::Applied((1, seq![1u8], example(0, 1).digest)),
            valid(transaction(initial(), example(0, 1), None).0),
    {
        let b = example(0, 1);
        assert(b.ops.len() == 2);
        assert(b.ops[0].key != b.ops[1].key);
        assert forall |i: int| 0 <= i < b.ops.len() implies
            b.ops[i].value >= 0 && b.ops[i].label <= b.clearance by {
            assert(i == 0 || i == 1);
        }
        assert(admitted(b));
        assert(valid(initial()));
        atomicity(initial(), b, None);
    }

    #[verifier::verify]
    proof fn retry()
        ensures ({
            let b = example(0, 1);
            let first = transaction(initial(), b, None);
            let r = (1nat, b.key, b.digest);
            first.1 == ResultCode::Applied(r) && transaction(first.0, b, None) == (first.0, ResultCode::Replayed(r))
        }),
    {
        multi_write();
        let b = example(0, 1);
        let post = transaction(initial(), b, None).0;
        assert(post.replay_log.dom().contains(b.key));
        exactly_once(post, b, None);
    }

    #[verifier::verify]
    proof fn chain()
        ensures admitted(example(1, 2)), ({
            let a = example(0, 1);
            let b = example(1, 2);
            let first = transaction(initial(), a, None);
            let second = transaction(first.0, b, None);
            &&& first.0.current_version == 1 && second.0.current_version == 2
            &&& first.1 == ResultCode::Applied((1, a.key, a.digest))
            &&& second.1 == ResultCode::Applied((2, b.key, b.digest))
            &&& second.0 == apply_all(apply_all(initial(), a), b) && valid(second.0)
            &&& transaction(second.0, a, None) == (second.0, ResultCode::Replayed((1, a.key, a.digest)))
        }),
    {
        multi_write();
        let a = example(0, 1);
        let b = example(1, 2);
        assert(a.key[0] != b.key[0]);
        assert(b.ops.len() == 2);
        assert(b.ops[0].key != b.ops[1].key);
        assert forall |i: int| 0 <= i < b.ops.len() implies
            b.ops[i].value >= 0 && b.ops[i].label <= b.clearance by {
            assert(i == 0 || i == 1);
        }
        assert(admitted(b));
        let first = transaction(initial(), a, None).0;
        assert(!first.replay_log.dom().contains(b.key));
        atomicity(first, b, None);
        let second = transaction(first, b, None).0;
        assert(second.replay_log.dom().contains(a.key));
        exactly_once(second, a, None);
    }
}
