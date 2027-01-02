use std::collections::{BTreeMap, BTreeSet};

use norn_ir::LinkId;
use norn_ir::v2::core::{Block, CoreProgram, Footprint, FootprintMap, Op, ReadPath, ReadSource};
use norn_ir::v2::idx::{Idx, TableId, ValueId};

use crate::tally;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadSet {
    pub by_source: FootprintMap,
    pub whole_aliases: BTreeSet<String>,
    pub link_hops: BTreeSet<(String, Vec<LinkId>)>,
}

impl ReadSet {
    fn classify(paths: &Footprint, aliases: &BTreeMap<String, ReadSource>) -> Self {
        let mut set = Self::default();
        for (path, exists) in paths
            .reads
            .iter()
            .map(|path| (path, false))
            .chain(paths.exists.iter().map(|path| (path, true)))
        {
            for len in 1..=path.hops.len() {
                if let Some(hops) = path.hops.get(..len) {
                    set.link_hops.insert((path.alias.clone(), hops.to_vec()));
                }
            }
            let Some(source) = aliases.get(&path.alias) else {
                set.whole_aliases.insert(path.alias.clone());
                continue;
            };
            let footprint = set.by_source.entry(*source).or_default();
            if exists {
                footprint.exists.insert(path.clone());
            } else {
                footprint.reads.insert(path.clone());
            }
        }
        set
    }

    fn holds(&self, path: &ReadPath, exists: bool) -> bool {
        self.whole_aliases.contains(&path.alias)
            || self.by_source.values().any(|footprint| {
                if exists {
                    footprint.exists.contains(path)
                } else {
                    footprint.reads.contains(path)
                }
            })
    }

    #[must_use]
    pub fn covers(&self, executed: &Footprint) -> bool {
        executed.reads.iter().all(|path| self.holds(path, false))
            && executed.exists.iter().all(|path| self.holds(path, true))
    }

    pub(crate) fn covers_exists(&self, path: &ReadPath) -> bool {
        self.holds(path, true)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Footprints {
    pub prefetch: ReadSet,
    pub output: ReadSet,
}

#[derive(Clone)]
enum BitFp {
    Inline(u64, u64),
    Spill(Box<[u64]>),
}

impl BitFp {
    #[inline]
    const fn empty() -> Self {
        Self::Inline(0, 0)
    }
}

struct Universe<'a> {
    reads: Vec<&'a ReadPath>,
    exists: Vec<&'a ReadPath>,
    read_words: usize,
    exists_words: usize,
}

impl<'a> Universe<'a> {
    fn new(all: &'a Footprint) -> Self {
        let reads: Vec<&'a ReadPath> = all.reads.iter().collect();
        let exists: Vec<&'a ReadPath> = all.exists.iter().collect();
        let read_words = reads.len().div_ceil(64);
        let exists_words = exists.len().div_ceil(64);
        Self {
            reads,
            exists,
            read_words,
            exists_words,
        }
    }

    fn single_read(&self, path: &ReadPath) -> BitFp {
        let Ok(idx) = self.reads.binary_search(&path) else {
            return BitFp::empty();
        };
        if let Some(bit) = u32::try_from(idx).ok().filter(|&b| b < 64) {
            return BitFp::Inline(1_u64.checked_shl(bit).unwrap_or(0), 0);
        }
        let mut words =
            vec![0_u64; self.read_words.saturating_add(self.exists_words)].into_boxed_slice();
        let word = idx.checked_div(64).unwrap_or(0);
        let bit = u32::try_from(idx.checked_rem(64).unwrap_or(0)).unwrap_or(0);
        if let (Some(slot), Some(mask)) = (words.get_mut(word), 1_u64.checked_shl(bit)) {
            *slot = mask;
        }
        BitFp::Spill(words)
    }

    fn single_exists(&self, path: &ReadPath) -> BitFp {
        let Ok(idx) = self.exists.binary_search(&path) else {
            return BitFp::empty();
        };
        if let Some(bit) = u32::try_from(idx).ok().filter(|&b| b < 64) {
            return BitFp::Inline(0, 1_u64.checked_shl(bit).unwrap_or(0));
        }
        let mut words =
            vec![0_u64; self.read_words.saturating_add(self.exists_words)].into_boxed_slice();
        let word = self
            .read_words
            .saturating_add(idx.checked_div(64).unwrap_or(0));
        let bit = u32::try_from(idx.checked_rem(64).unwrap_or(0)).unwrap_or(0);
        if let (Some(slot), Some(mask)) = (words.get_mut(word), 1_u64.checked_shl(bit)) {
            *slot = mask;
        }
        BitFp::Spill(words)
    }

    #[inline]
    fn union_assign(&self, dst: &mut BitFp, src: &BitFp) -> bool {
        match (dst, src) {
            (BitFp::Inline(dr, de), BitFp::Inline(sr, se)) => {
                let nr = *dr | *sr;
                let ne = *de | *se;
                let changed = nr != *dr || ne != *de;
                *dr = nr;
                *de = ne;
                changed
            }
            (BitFp::Spill(dwords), BitFp::Inline(sr, se)) => {
                let mut changed = false;
                if *sr != 0
                    && self.read_words > 0
                    && let Some(slot) = dwords.first_mut()
                {
                    let n = *slot | *sr;
                    if n != *slot {
                        *slot = n;
                        changed = true;
                    }
                }
                if *se != 0
                    && self.exists_words > 0
                    && let Some(slot) = dwords.get_mut(self.read_words)
                {
                    let n = *slot | *se;
                    if n != *slot {
                        *slot = n;
                        changed = true;
                    }
                }
                changed
            }
            (BitFp::Spill(dwords), BitFp::Spill(swords)) => {
                let mut changed = false;
                for (d, &s) in dwords.iter_mut().zip(swords.iter()) {
                    let n = *d | s;
                    if n != *d {
                        *d = n;
                        changed = true;
                    }
                }
                changed
            }
            (slot @ BitFp::Inline(_, _), BitFp::Spill(swords)) => {
                let BitFp::Inline(old_r, old_e) = *slot else {
                    return false;
                };
                let r0 = if self.read_words > 0 {
                    swords.first().copied().unwrap_or(0)
                } else {
                    0
                };
                let e0 = if self.exists_words > 0 {
                    swords.get(self.read_words).copied().unwrap_or(0)
                } else {
                    0
                };
                let mut changed = (old_r | r0) != old_r || (old_e | e0) != old_e;
                let mut has_hi = false;
                for (i, &w) in swords.iter().enumerate() {
                    let is_read_head = self.read_words > 0 && i == 0;
                    let is_exists_head = self.exists_words > 0 && i == self.read_words;
                    if !is_read_head && !is_exists_head && w != 0 {
                        has_hi = true;
                        changed = true;
                    }
                }
                if has_hi {
                    let mut dwords = swords.clone();
                    if self.read_words > 0
                        && let Some(first) = dwords.first_mut()
                    {
                        *first |= old_r;
                    }
                    if self.exists_words > 0
                        && let Some(first_e) = dwords.get_mut(self.read_words)
                    {
                        *first_e |= old_e;
                    }
                    *slot = BitFp::Spill(dwords);
                } else {
                    *slot = BitFp::Inline(old_r | r0, old_e | e0);
                }
                changed
            }
        }
    }

    #[inline]
    fn opt_union_assign(&self, dst: &mut Option<BitFp>, src: Option<BitFp>) -> bool {
        match (dst, src) {
            (_, None) => false,
            (slot @ None, Some(fp)) => {
                *slot = Some(fp);
                true
            }
            (Some(target), Some(fp)) => self.union_assign(target, &fp),
        }
    }

    #[inline]
    fn opt_union_assign_ref(&self, dst: &mut Option<BitFp>, src: &BitFp) {
        match dst {
            None => *dst = Some(src.clone()),
            Some(target) => {
                self.union_assign(target, src);
            }
        }
    }

    fn materialize(&self, fp: &BitFp) -> Footprint {
        let mut out = Footprint::default();
        match fp {
            BitFp::Inline(r, e) => {
                collect_bits(*r, 0, &self.reads, &mut out.reads);
                collect_bits(*e, 0, &self.exists, &mut out.exists);
            }
            BitFp::Spill(words) => {
                if let Some(read_slice) = words.get(..self.read_words) {
                    for (word_idx, &word) in read_slice.iter().enumerate() {
                        collect_bits(
                            word,
                            word_idx.saturating_mul(64),
                            &self.reads,
                            &mut out.reads,
                        );
                    }
                }
                if let Some(exists_slice) = words.get(self.read_words..) {
                    for (word_idx, &word) in exists_slice.iter().enumerate() {
                        collect_bits(
                            word,
                            word_idx.saturating_mul(64),
                            &self.exists,
                            &mut out.exists,
                        );
                    }
                }
            }
        }
        out
    }
}

fn collect_bits(mut mask: u64, base: usize, paths: &[&ReadPath], out: &mut BTreeSet<ReadPath>) {
    while mask != 0 {
        let bit = base.saturating_add(usize::try_from(mask.trailing_zeros()).unwrap_or(0));
        if let Some(path) = paths.get(bit) {
            out.insert((*path).clone());
        }
        mask &= mask.wrapping_sub(1);
    }
}

enum ValueStore {
    Dense(Vec<BitFp>),
    Sparse(BTreeMap<ValueId, BitFp>),
}

impl ValueStore {
    fn new(max_id: usize, let_count: usize) -> Self {
        let dense_cap = let_count.saturating_mul(4).saturating_add(64).min(16_384);
        if let Some(len) = max_id.checked_add(1)
            && len <= dense_cap
        {
            Self::Dense(vec![BitFp::empty(); len])
        } else {
            Self::Sparse(BTreeMap::new())
        }
    }

    #[inline]
    fn get_ref(&self, id: ValueId) -> Option<&BitFp> {
        match self {
            Self::Dense(values) => usize::try_from(id.raw())
                .ok()
                .and_then(|idx| values.get(idx)),
            Self::Sparse(values) => values.get(&id),
        }
    }

    #[inline]
    fn insert(&mut self, id: ValueId, fp: BitFp) {
        match self {
            Self::Dense(values) => {
                if let Ok(idx) = usize::try_from(id.raw())
                    && let Some(slot) = values.get_mut(idx)
                {
                    *slot = fp;
                    return;
                }
                let mut map = BTreeMap::new();
                for (idx, item) in std::mem::take(values).into_iter().enumerate() {
                    if let Ok(raw) = u32::try_from(idx) {
                        map.insert(ValueId::from_raw(raw), item);
                    }
                }
                map.insert(id, fp);
                *self = Self::Sparse(map);
            }
            Self::Sparse(values) => {
                values.insert(id, fp);
            }
        }
    }
}

fn note_id(max_id: &mut usize, id: ValueId) {
    if let Ok(raw) = usize::try_from(id.raw())
        && raw > *max_id
    {
        *max_id = raw;
    }
}

pub(crate) fn infer(
    program: &CoreProgram,
    aliases: &BTreeMap<String, ReadSource>,
    trapping: &BTreeSet<ValueId>,
) -> (Footprints, Footprint) {
    let mut all = Footprint::default();
    let mut max_id = 0_usize;
    let mut let_count = 0_usize;
    let mut blocks = vec![&program.body];
    for table in program.tables.iter() {
        for arm in table.arms.iter() {
            blocks.extend(arm.guard.iter());
            blocks.push(&arm.body);
        }
    }
    while let Some(block) = blocks.pop() {
        note_id(&mut max_id, block.result);
        let_count = let_count.saturating_add(block.lets.len());
        for binding in &block.lets {
            note_id(&mut max_id, binding.id);
            match &binding.op {
                Op::Read { path } => {
                    all.reads.insert(path.clone());
                }
                Op::Exists { path } => {
                    all.exists.insert(path.clone());
                }
                Op::If {
                    then, otherwise, ..
                } => blocks.extend([then, otherwise]),
                Op::Fold {
                    acc, elem, step, ..
                } => {
                    note_id(&mut max_id, *acc);
                    note_id(&mut max_id, *elem);
                    blocks.push(step);
                }
                Op::AgreeBy { elem, step, .. } => {
                    note_id(&mut max_id, *elem);
                    blocks.push(step);
                }
                Op::Const { .. }
                | Op::Param { .. }
                | Op::Un { .. }
                | Op::Bin { .. }
                | Op::Div { .. }
                | Op::DateAddMonths { .. }
                | Op::IntervalsOverlap { .. }
                | Op::StartsWith { .. }
                | Op::Take { .. }
                | Op::Tokens { .. }
                | Op::DaysBetween { .. }
                | Op::SecondsBetween { .. }
                | Op::AddDays { .. }
                | Op::AddSeconds { .. }
                | Op::ResolveLocalTimestamp { .. }
                | Op::ListConcat { .. }
                | Op::Tally { .. }
                | Op::ListQuery { .. }
                | Op::ScaledBinary { .. }
                | Op::Match { .. }
                | Op::Unwrap { .. }
                | Op::Record { .. }
                | Op::List { .. }
                | Op::Field { .. }
                | Op::Declassify { .. }
                | Op::Endorse { .. }
                | Op::ReadSetting { .. } => {}
            }
        }
    }
    if all.reads.is_empty() && all.exists.is_empty() {
        return (Footprints::default(), all);
    }
    let universe = Universe::new(&all);
    let mut deps = Deps {
        program,
        trapping,
        universe: &universe,
        by_value: ValueStore::new(max_id, let_count),
    };
    let (output_bits, _) = deps.block(&program.body);
    let output = universe.materialize(&output_bits);
    (
        Footprints {
            prefetch: ReadSet::classify(&all, aliases),
            output: ReadSet::classify(&output, aliases),
        },
        all,
    )
}

struct Deps<'p, 'u> {
    program: &'p CoreProgram,
    trapping: &'p BTreeSet<ValueId>,
    universe: &'u Universe<'u>,
    by_value: ValueStore,
}

impl Deps<'_, '_> {
    #[inline]
    fn get(&self, id: ValueId) -> BitFp {
        self.by_value
            .get_ref(id)
            .cloned()
            .unwrap_or_else(BitFp::empty)
    }

    #[inline]
    fn union_from(&self, dst: &mut BitFp, id: ValueId) {
        if let Some(src) = self.by_value.get_ref(id) {
            self.universe.union_assign(dst, src);
        }
    }

    fn union_ids(&self, ids: impl IntoIterator<Item = ValueId>) -> BitFp {
        let mut acc = BitFp::empty();
        for id in ids {
            self.union_from(&mut acc, id);
        }
        acc
    }

    #[inline]
    fn union_pair(&self, a: ValueId, b: ValueId) -> BitFp {
        let mut acc = self.get(a);
        self.union_from(&mut acc, b);
        acc
    }

    #[inline]
    fn is_trapping(&self, id: ValueId) -> bool {
        self.trapping.contains(&id)
    }

    fn block(&mut self, block: &Block) -> (BitFp, Option<BitFp>) {
        let mut traps: Option<BitFp> = None;
        for binding in &block.lets {
            let (footprint, nested_traps) = self.op(&binding.op);
            if self.is_trapping(binding.id) {
                self.universe.opt_union_assign_ref(&mut traps, &footprint);
            }
            self.universe.opt_union_assign(&mut traps, nested_traps);
            self.by_value.insert(binding.id, footprint);
        }
        let mut output = self.get(block.result);
        if let Some(t) = &traps {
            self.universe.union_assign(&mut output, t);
        }
        (output, traps)
    }

    fn op(&mut self, op: &Op) -> (BitFp, Option<BitFp>) {
        match op {
            Op::Const { .. } | Op::Param { .. } | Op::ReadSetting { as_of: None, .. } => {
                (BitFp::empty(), None)
            }
            Op::ReadSetting {
                as_of: Some(date), ..
            } => (self.get(*date), None),
            Op::Read { path } => (self.universe.single_read(path), None),
            Op::Exists { path } => (self.universe.single_exists(path), None),
            Op::Un { arg: value, .. }
            | Op::Take { text: value, .. }
            | Op::Tokens { text: value, .. }
            | Op::Unwrap { value }
            | Op::Field { record: value, .. }
            | Op::Declassify { value, .. }
            | Op::Endorse { value, .. } => (self.get(*value), None),
            Op::Record { fields } => (self.union_ids(fields.values().copied()), None),
            Op::List { items } => (self.union_ids(items.iter().copied()), None),
            Op::Bin { .. }
            | Op::ListConcat { .. }
            | Op::ScaledBinary { .. }
            | Op::Div { .. }
            | Op::DateAddMonths { .. }
            | Op::StartsWith { .. }
            | Op::DaysBetween { .. }
            | Op::SecondsBetween { .. }
            | Op::AddDays { .. }
            | Op::AddSeconds { .. } => (self.binary_op(op), None),
            Op::ListQuery { list, query } => (
                self.union_ids(std::iter::once(*list).chain(query.operand())),
                None,
            ),
            Op::AgreeBy {
                list, elem, step, ..
            } => {
                let items = self.get(*list);
                self.by_value.insert(*elem, items.clone());
                let (mut out, mut traps) = self.block(step);
                self.universe.union_assign(&mut out, &items);
                if let Some(fp) = &mut traps {
                    self.universe.union_assign(fp, &items);
                }
                (out, traps)
            }
            Op::Tally {
                list,
                filter,
                measure,
            } => (
                self.union_ids(
                    [
                        Some(*list),
                        filter.as_ref().map(|filter| filter.rhs),
                        tally::measure_rhs(measure),
                    ]
                    .into_iter()
                    .flatten(),
                ),
                None,
            ),
            Op::IntervalsOverlap {
                a_start,
                a_end,
                b_start,
                b_end,
            } => (self.union_ids([*a_start, *a_end, *b_start, *b_end]), None),
            Op::ResolveLocalTimestamp {
                local,
                zone,
                policy,
            } => (self.union_ids([*local, *zone, *policy]), None),
            Op::If {
                cond,
                then,
                otherwise,
            } => self.if_op(*cond, then, otherwise),
            Op::Match { table, scrutinees } => self.match_op(*table, scrutinees),
            Op::Fold {
                list,
                init,
                acc,
                elem,
                step,
            } => self.fold_op((*list, *init), (*acc, *elem), step),
        }
    }

    fn binary_op(&self, op: &Op) -> BitFp {
        let (a, b) = match op {
            Op::Bin { lhs, rhs, .. }
            | Op::ListConcat { lhs, rhs }
            | Op::ScaledBinary { lhs, rhs, .. } => (*lhs, *rhs),
            Op::Div { num, den, .. } => (*num, *den),
            Op::DateAddMonths { date, months, .. } => (*date, *months),
            Op::StartsWith { text, prefix } => (*text, *prefix),
            Op::DaysBetween { from, to } | Op::SecondsBetween { from, to } => (*from, *to),
            Op::AddDays { date, days } => (*date, *days),
            Op::AddSeconds { instant, seconds } => (*instant, *seconds),
            Op::Const { .. }
            | Op::Param { .. }
            | Op::Read { .. }
            | Op::Exists { .. }
            | Op::Un { .. }
            | Op::Take { .. }
            | Op::Tokens { .. }
            | Op::Unwrap { .. }
            | Op::Field { .. }
            | Op::Declassify { .. }
            | Op::Endorse { .. }
            | Op::ReadSetting { .. }
            | Op::Record { .. }
            | Op::List { .. }
            | Op::Tally { .. }
            | Op::ListQuery { .. }
            | Op::IntervalsOverlap { .. }
            | Op::ResolveLocalTimestamp { .. }
            | Op::If { .. }
            | Op::Match { .. }
            | Op::Fold { .. }
            | Op::AgreeBy { .. } => return BitFp::empty(),
        };
        self.union_pair(a, b)
    }

    fn if_op(&mut self, cond: ValueId, then: &Block, otherwise: &Block) -> (BitFp, Option<BitFp>) {
        let cond_fp = self.get(cond);
        let (mut then_fp, mut traps) = self.block(then);
        let (else_fp, else_traps) = self.block(otherwise);
        self.universe.union_assign(&mut then_fp, &else_fp);
        self.universe.union_assign(&mut then_fp, &cond_fp);
        self.universe.opt_union_assign(&mut traps, else_traps);
        if let Some(fp) = &mut traps {
            self.universe.union_assign(fp, &cond_fp);
        }
        (then_fp, traps)
    }

    fn match_op(&mut self, table: TableId, scrutinees: &[ValueId]) -> (BitFp, Option<BitFp>) {
        let scrut = self.union_ids(scrutinees.iter().copied());
        let mut out = scrut.clone();
        let mut traps: Option<BitFp> = None;
        let program = self.program;
        if let Some(table) = program.tables.get(table) {
            let mut guard_prefix = BitFp::empty();
            for arm in table.arms.iter() {
                if let Some(guard) = &arm.guard {
                    let (guard_fp, guard_traps) = self.block(guard);
                    self.universe.union_assign(&mut out, &guard_fp);
                    if let Some(mut fp) = guard_traps {
                        self.universe.union_assign(&mut fp, &guard_prefix);
                        self.universe.opt_union_assign(&mut traps, Some(fp));
                    }
                    self.universe.union_assign(&mut guard_prefix, &guard_fp);
                }
                let (body_fp, body_traps) = self.block(&arm.body);
                self.universe.union_assign(&mut out, &body_fp);
                if let Some(mut fp) = body_traps {
                    self.universe.union_assign(&mut fp, &guard_prefix);
                    self.universe.opt_union_assign(&mut traps, Some(fp));
                }
            }
        }
        if let Some(fp) = &mut traps {
            self.universe.union_assign(fp, &scrut);
        }
        (out, traps)
    }

    fn fold_op(
        &mut self,
        (list, init): (ValueId, ValueId),
        (acc, elem): (ValueId, ValueId),
        step: &Block,
    ) -> (BitFp, Option<BitFp>) {
        let items = self.get(list);
        let mut state = items.clone();
        self.union_from(&mut state, init);
        let mut traps: Option<BitFp> = None;
        self.by_value.insert(elem, items);
        loop {
            self.by_value.insert(acc, state.clone());
            let (step_fp, step_traps) = self.block(step);
            let traps_changed = if let Some(mut fp) = step_traps {
                self.universe.union_assign(&mut fp, &state);
                self.universe.opt_union_assign(&mut traps, Some(fp))
            } else {
                false
            };
            let state_changed = self.universe.union_assign(&mut state, &step_fp);
            if !state_changed && !traps_changed {
                break (state, traps);
            }
        }
    }
}
