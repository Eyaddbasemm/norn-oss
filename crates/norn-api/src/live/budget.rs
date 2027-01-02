use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ops::Deref;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use sha2::{Digest as _, Sha256};

use super::budget_core::{Ledger, Ticket};
use super::text::{Memory, Shared};
use super::{Held, Line, Question};

const MAX_LINES: usize = 1_024;
const MIB: usize = 1_024 * 1_024;
const MAX_PROCESS_MIB: usize = 256;
const MOST_PROCESS_MIB: usize = 64 * 1_024;
const TRIM_STEP: usize = 2 * 1_024 * 1_024;
const MAX_REMEMBERED: usize = 1_024;
const MOST_HITS: u8 = 3;
const SMALL_SHARE: usize = 10;
const SWEEP_FROM: usize = 64;

static SHARED: OnceLock<Arc<HeldBudget>> = OnceLock::new();

#[derive(Default)]
struct Lines {
    buckets: HashMap<u64, Vec<Arc<Line>>>,
    count: usize,
}

impl Lines {
    #[cfg(all(test, not(target_arch = "wasm32")))]
    fn len(&self) -> usize {
        self.buckets.len()
    }

    const fn count(&self) -> usize {
        self.count
    }

    const fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn get(&self, hash: u64) -> Option<&Vec<Arc<Line>>> {
        self.buckets.get(&hash)
    }

    fn push(&mut self, hash: u64, line: Arc<Line>) {
        self.buckets.entry(hash).or_default().push(line);
        self.count = self.count.saturating_add(1);
    }

    fn iter(&self) -> impl Iterator<Item = &Arc<Line>> {
        self.buckets.values().flatten()
    }

    fn take(&mut self, hash: u64, ticket: Option<Ticket>) -> Option<Arc<Line>> {
        let bucket = self.buckets.get_mut(&hash)?;
        let place = bucket.iter().position(|line| line.ticket == ticket)?;
        let line = bucket.swap_remove(place);
        self.count = self.count.saturating_sub(1);
        if bucket.is_empty() {
            self.buckets.remove(&hash);
        }
        Some(line)
    }
}

struct Entry {
    ticket: Ticket,
    shelf_id: u64,
    hash: u64,
    shelf: Weak<Shelf>,
}

struct ShelfTrack {
    bytes: usize,
    shelf: Weak<Shelf>,
    small: VecDeque<Entry>,
    main: VecDeque<Entry>,
}

impl ShelfTrack {
    const fn new(shelf: Weak<Shelf>) -> Self {
        Self {
            bytes: 0,
            shelf,
            small: VecDeque::new(),
            main: VecDeque::new(),
        }
    }

    fn entries(&self) -> usize {
        self.small.len().saturating_add(self.main.len())
    }

    fn pop_next(&mut self) -> Option<(Entry, Queue)> {
        let small = self.small.len().saturating_mul(SMALL_SHARE) >= self.main.len();
        let first = if small {
            self.small.pop_front().map(|entry| (entry, Queue::Small))
        } else {
            None
        };
        first
            .or_else(|| self.main.pop_front().map(|entry| (entry, Queue::Main)))
            .or_else(|| self.small.pop_front().map(|entry| (entry, Queue::Small)))
    }
}

struct Queues {
    ledger: Ledger,
    shelves: BTreeMap<u64, ShelfTrack>,
    remembered: VecDeque<(u64, u64)>,
    trimmed: usize,
    let_go: usize,
    sweep_at: usize,
    walking: bool,
}

impl Queues {
    fn entries(&self) -> usize {
        self.shelves
            .values()
            .map(ShelfTrack::entries)
            .fold(0, usize::saturating_add)
    }

    fn fair_share(&self, limit: usize) -> usize {
        let active = self
            .shelves
            .values()
            .filter(|track| track.bytes > 0)
            .count();
        limit.checked_div(active).unwrap_or(limit)
    }

    fn shelf_bytes(&self, shelf_id: u64) -> usize {
        self.shelves.get(&shelf_id).map_or(0, |track| track.bytes)
    }

    fn adjust_shelf(&mut self, shelf_id: u64, before: usize, now: usize) {
        if let Some(track) = self.shelves.get_mut(&shelf_id) {
            track.bytes = track.bytes.saturating_sub(before).saturating_add(now);
        }
    }

    fn debit_shelf(&mut self, shelf_id: u64, before: usize) {
        if let Some(track) = self.shelves.get_mut(&shelf_id) {
            track.bytes = track.bytes.saturating_sub(before);
        }
    }

    fn sweep(&mut self) {
        let Self {
            ledger, shelves, ..
        } = self;
        for track in shelves.values_mut() {
            track
                .small
                .retain(|entry| Ledger::weighed(ledger, entry.ticket).is_some());
            track
                .main
                .retain(|entry| Ledger::weighed(ledger, entry.ticket).is_some());
        }
        self.sweep_at = self.entries().saturating_mul(2).saturating_add(SWEEP_FROM);
    }

    fn pop_over_share(&mut self, limit: usize) -> Option<(Entry, Queue)> {
        let fair = self.fair_share(limit);
        let victim = self
            .shelves
            .iter()
            .filter(|(_, track)| track.bytes > fair && track.entries() > 0)
            .max_by_key(|(_, track)| track.bytes)
            .map(|(id, _)| *id)?;
        self.shelves.get_mut(&victim)?.pop_next()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldUse {
    pub bytes_used: usize,
    pub byte_limit: usize,
    pub entries: usize,
}

pub struct HeldBudget {
    limit: usize,
    queues: Mutex<Queues>,
}

pub(super) struct Pinned {
    line: Arc<Line>,
    pin: Pin,
}

enum Pin {
    Resident {
        hash: u64,
        ticket: Ticket,
        shelf: Arc<Shelf>,
    },
    Detached {
        shelf: Arc<Shelf>,
    },
}

pub(super) struct Shelf {
    id: u64,
    lines: Mutex<Lines>,
    memory: Memory,
    changes: Option<Ticket>,
    budget: Arc<HeldBudget>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Queue {
    Small,
    Main,
}

enum Fate {
    Gone(Arc<Line>),
    Unknown,
    Held,
    Again,
}

fn in_use(line: &Arc<Line>) -> bool {
    Arc::strong_count(line) > 1
}

pub(super) fn hit(hits: &AtomicU8) {
    let seen = hits.load(Ordering::Relaxed);
    if seen < MOST_HITS {
        hits.store(seen.saturating_add(1), Ordering::Relaxed);
    }
}

impl HeldBudget {
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            queues: Mutex::new(Queues {
                ledger: Ledger::new(),
                shelves: BTreeMap::new(),
                remembered: VecDeque::new(),
                trimmed: 0,
                let_go: 0,
                sweep_at: SWEEP_FROM,
                walking: false,
            }),
        }
    }

    pub(super) fn of_process() -> Arc<Self> {
        let usual = || Arc::new(Self::new(MAX_PROCESS_MIB.saturating_mul(MIB)));
        Arc::clone(SHARED.get_or_init(usual))
    }

    pub fn limit_process(mib: usize) -> Result<(), &'static str> {
        if !(1..=MOST_PROCESS_MIB).contains(&mib) {
            return Err("the live read limit is 1 to 65536 MiB");
        }
        let chosen = Arc::new(Self::new(mib.saturating_mul(MIB)));
        SHARED
            .set(chosen)
            .map_err(|_kept| "the live read limit is set once, before the first live read")
    }

    #[must_use]
    pub fn process_use() -> HeldUse {
        Self::of_process().in_use()
    }

    #[must_use]
    pub fn in_use(&self) -> HeldUse {
        HeldUse {
            bytes_used: self.bytes_used(),
            byte_limit: self.limit,
            entries: self.queues().entries(),
        }
    }

    fn queues(&self) -> MutexGuard<'_, Queues> {
        self.queues.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn bytes_used(&self) -> usize {
        Ledger::used(&self.queues().ledger)
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    fn shelf_bytes(&self, shelf_id: u64) -> usize {
        self.queues().shelf_bytes(shelf_id)
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    fn shelf_bytes_sum(&self) -> usize {
        self.queues()
            .shelves
            .values()
            .map(|track| track.bytes)
            .fold(0, usize::saturating_add)
    }

    fn shelf_over_budget(&self, shelf_id: u64, need: usize) -> bool {
        let queues = self.queues();
        let own = queues.shelf_bytes(shelf_id);
        let projected_own = own.saturating_add(need);
        if projected_own > self.limit {
            return true;
        }
        let total = queues
            .shelves
            .values()
            .map(|track| track.bytes)
            .fold(0, usize::saturating_add);
        if total.saturating_add(need) <= self.limit {
            return false;
        }
        let active = queues
            .shelves
            .values()
            .filter(|track| track.bytes > 0)
            .count()
            .saturating_add(usize::from(own == 0));
        let fair = self.limit.checked_div(active).unwrap_or(self.limit);
        projected_own > fair
    }

    fn is_shelf_over_share(&self, shelf_id: u64) -> bool {
        let queues = self.queues();
        queues.shelf_bytes(shelf_id) > queues.fair_share(self.limit)
    }

    fn over_share_shelves(&self) -> Vec<Arc<Shelf>> {
        let queues = self.queues();
        let fair = queues.fair_share(self.limit);
        let mut offenders: Vec<(usize, Arc<Shelf>)> = queues
            .shelves
            .values()
            .filter(|track| track.bytes > fair)
            .filter_map(|track| track.shelf.upgrade().map(|shelf| (track.bytes, shelf)))
            .collect();
        offenders.sort_by(|(left, _), (right, _)| right.cmp(left));
        offenders.into_iter().map(|(_, shelf)| shelf).collect()
    }

    fn admit(&self, holder: &Arc<Shelf>, hash: u64, bytes: usize) -> Option<Ticket> {
        let mut queues = self.queues();
        if queues.entries() >= queues.sweep_at {
            queues.sweep();
        }
        let ticket = Ledger::admit(&mut queues.ledger, bytes)?;
        let entry = Entry {
            ticket,
            shelf_id: holder.id,
            hash,
            shelf: Arc::downgrade(holder),
        };
        let known = (holder.id, hash);
        let place = queues.remembered.iter().position(|held| *held == known);
        let promoted = if let Some(place) = place {
            queues.remembered.remove(place);
            true
        } else {
            false
        };
        let track = queues
            .shelves
            .entry(holder.id)
            .or_insert_with(|| ShelfTrack::new(Arc::downgrade(holder)));
        track.bytes = track.bytes.saturating_add(bytes);
        if promoted {
            track.main.push_back(entry);
        } else {
            track.small.push_back(entry);
        }
        Some(ticket)
    }

    fn admit_changes(&self, shelf_id: u64, holder: Weak<Shelf>) -> Option<Ticket> {
        let mut queues = self.queues();
        let ticket = Ledger::admit(&mut queues.ledger, 0)?;
        queues
            .shelves
            .entry(shelf_id)
            .or_insert_with(|| ShelfTrack::new(holder));
        Some(ticket)
    }

    fn reweigh(&self, shelf_id: u64, ticket: Ticket, bytes: usize) {
        let mut queues = self.queues();
        if let Some(before) = Ledger::reweigh(&mut queues.ledger, ticket, bytes) {
            queues.adjust_shelf(shelf_id, before, bytes);
        }
    }

    fn forget(&self, shelf_id: u64, ticket: Ticket) {
        let mut queues = self.queues();
        if let Some(before) = Ledger::forget(&mut queues.ledger, ticket) {
            queues.debit_shelf(shelf_id, before);
            queues.trimmed = queues.trimmed.saturating_sub(before);
        }
    }

    fn let_go(&self, ticket: Ticket, changes: usize) {
        let mut queues = self.queues();
        let bytes = Ledger::weighed(&queues.ledger, ticket).unwrap_or(0);
        let bytes = bytes.saturating_add(changes);
        queues.let_go = queues.let_go.saturating_add(bytes);
    }

    fn begins_walk(&self) -> Option<usize> {
        let mut queues = self.queues();
        let over = Ledger::used(&queues.ledger).saturating_sub(self.limit);
        let grown = Ledger::used(&queues.ledger).saturating_sub(queues.trimmed);
        let little = grown <= TRIM_STEP.min(self.limit) && queues.let_go < TRIM_STEP.min(over);
        if queues.walking || over == 0 || little {
            return None;
        }
        queues.let_go = 0;
        queues.walking = true;
        Some(queues.entries())
    }

    pub(super) fn stay_within(&self) {
        while let Some(entries) = self.begins_walk() {
            let mut walk = Walk {
                budget: self,
                aside: Vec::new(),
                cut_short: true,
            };
            let rounds = usize::from(MOST_HITS).saturating_add(2);
            let visits = entries.saturating_add(1).saturating_mul(rounds);
            walk.cut_short = !walk.lets_go(visits, false);
            if self.bytes_used() > self.limit {
                walk.put_back(&mut self.queues());
                walk.clear_over_share_changes();
                let _seen_all = walk.lets_go(entries.saturating_add(1), true);
            }
        }
    }

    fn next(&self) -> Option<(Entry, Queue)> {
        let mut queues = self.queues();
        if Ledger::used(&queues.ledger) <= self.limit {
            return None;
        }
        queues.pop_over_share(self.limit)
    }
}

struct Walk<'a> {
    budget: &'a HeldBudget,
    aside: Vec<(Entry, Queue)>,
    cut_short: bool,
}

impl Walk<'_> {
    fn clear_over_share_changes(&self) {
        for shelf in self.budget.over_share_shelves() {
            if self.budget.bytes_used() <= self.budget.limit {
                break;
            }
            if self.budget.is_shelf_over_share(shelf.id) {
                shelf.let_changes_go(true);
            }
        }
    }

    fn lets_go(&mut self, visits: usize, shortens: bool) -> bool {
        for _ in 0..visits {
            let Some((entry, queue)) = self.budget.next() else {
                return true;
            };
            let Some(holder) = entry.shelf.upgrade() else {
                continue;
            };
            match holder.judge(&entry, queue, shortens) {
                Fate::Unknown => {}
                Fate::Held => {
                    if shortens {
                        holder.let_changes_go(true);
                    }
                    self.aside.push((entry, queue));
                }
                Fate::Again => {
                    let mut queues = self.budget.queues();
                    if let Some(track) = queues.shelves.get_mut(&entry.shelf_id) {
                        track.main.push_back(entry);
                    }
                }
                Fate::Gone(line) => {
                    let mut queues = self.budget.queues();
                    if let Some(before) = Ledger::forget(&mut queues.ledger, entry.ticket) {
                        queues.debit_shelf(holder.id, before);
                    }
                    if queue == Queue::Small {
                        queues.remembered.push_back((holder.id, entry.hash));
                        if queues.remembered.len() > MAX_REMEMBERED {
                            queues.remembered.pop_front();
                        }
                    }
                    drop(queues);
                    drop(line);
                    holder.let_changes_go(holder.is_empty());
                }
            }
        }
        false
    }

    fn put_back(&mut self, queues: &mut Queues) {
        for (entry, queue) in self.aside.drain(..) {
            if let Some(track) = queues.shelves.get_mut(&entry.shelf_id) {
                match queue {
                    Queue::Small => track.small.push_back(entry),
                    Queue::Main => track.main.push_back(entry),
                }
            }
        }
    }
}

impl Drop for Walk<'_> {
    fn drop(&mut self) {
        let budget = self.budget;
        let mut queues = budget.queues();
        self.put_back(&mut queues);
        let used = Ledger::used(&queues.ledger);
        let settled = used > budget.limit && !self.cut_short;
        queues.trimmed = if settled { used } else { 0 };
        queues.walking = false;
    }
}

impl Shelf {
    pub(super) fn new(budget: Arc<HeldBudget>) -> Arc<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        Arc::new_cyclic(|weak| {
            let changes = budget.admit_changes(id, Weak::clone(weak));
            Self {
                id,
                lines: Mutex::default(),
                memory: Memory::default(),
                changes,
                budget,
            }
        })
    }

    fn lines(&self) -> MutexGuard<'_, Lines> {
        self.lines.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn budget(&self) -> &HeldBudget {
        &self.budget
    }

    fn pin(self: &Arc<Self>, hash: u64, line: &Arc<Line>) -> Pinned {
        let pin = match line.ticket {
            Some(ticket) => Pin::Resident {
                hash,
                ticket,
                shelf: Arc::clone(self),
            },
            None => Pin::Detached {
                shelf: Arc::clone(self),
            },
        };
        Pinned {
            line: Arc::clone(line),
            pin,
        }
    }

    fn detached(self: &Arc<Self>, question: Question, held: Held, now: u64) -> Pinned {
        Pinned {
            line: Arc::new(Line::new(question, held, None, now)),
            pin: Pin::Detached {
                shelf: Arc::clone(self),
            },
        }
    }

    fn over_budget(&self, need: usize) -> bool {
        self.budget.shelf_over_budget(self.id, need)
    }

    fn trim_self(&self, lines: &mut Lines, need: usize) {
        while self.over_budget(need) && self.drop_oldest(lines) {}
        if self.over_budget(need) {
            self.let_changes_go(true);
        }
        if self.over_budget(need) {
            for line in lines.iter() {
                if !self.over_budget(need) {
                    break;
                }
                if let Some(ticket) = line.ticket
                    && let Ok(mut held) = line.held.try_lock()
                {
                    held.keep_latest();
                    self.budget.reweigh(self.id, ticket, held.size());
                }
            }
        }
    }

    fn unpin(&self, hash: u64, ticket: Ticket) {
        let lines = self.lines();
        let bucket = lines.get(hash);
        let line = bucket.and_then(|bucket| bucket.iter().find(|line| line.ticket == Some(ticket)));
        let idle = line.is_some_and(|line| !in_use(line));
        drop(lines);
        if idle {
            self.budget.let_go(ticket, self.memory.changes_size());
            self.budget.stay_within();
        }
    }

    pub(super) fn line(self: &Arc<Self>, question: Question, now: u64) -> Pinned {
        let Question {
            pathname,
            query,
            access,
            ..
        } = &question;
        let hash = place([pathname, query, access.scope()]);
        let mut lines = self.lines();
        let bucket = lines.get(hash);
        let known = bucket.and_then(|bucket| bucket.iter().find(|line| line.question == question));
        if let Some(known) = known {
            known.used.store(now, Ordering::Release);
            hit(&known.hits);
            return self.pin(hash, known);
        }
        while lines.count() >= MAX_LINES && self.drop_oldest(&mut lines) {}
        let held = Held::of(&question);
        if lines.count() >= MAX_LINES {
            drop(lines);
            return self.detached(question, held, now);
        }
        let need = held.size();
        if self.over_budget(need) {
            self.trim_self(&mut lines, need);
        }
        if self.over_budget(need) {
            drop(lines);
            return self.detached(question, held, now);
        }
        let Some(ticket) = self.budget.admit(self, hash, need) else {
            drop(lines);
            return self.detached(question, held, now);
        };
        let line = Arc::new(Line::new(question, held, Some(ticket), now));
        let pinned = self.pin(hash, &line);
        lines.push(hash, line);
        pinned
    }

    fn drop_oldest(&self, lines: &mut Lines) -> bool {
        let oldest = lines
            .buckets
            .iter()
            .flat_map(|(hash, bucket)| bucket.iter().map(move |line| (*hash, line)))
            .filter(|(_, line)| !in_use(line))
            .min_by_key(|(_, line)| line.used.load(Ordering::Acquire))
            .map(|(hash, line)| (hash, line.ticket));
        let Some((hash, ticket)) = oldest else {
            return false;
        };
        let dropped = lines.take(hash, ticket);
        if let Some(ticket) = ticket {
            self.budget.forget(self.id, ticket);
        }
        dropped.is_some()
    }

    fn judge(&self, entry: &Entry, queue: Queue, shortens: bool) -> Fate {
        let mut lines = self.lines();
        let bucket = lines.get(entry.hash);
        let found =
            bucket.and_then(|bucket| bucket.iter().find(|line| line.ticket == Some(entry.ticket)));
        let Some(line) = found else {
            return Fate::Unknown;
        };
        if in_use(line) {
            if shortens && let Ok(mut held) = line.held.try_lock() {
                held.keep_latest();
                self.budget.reweigh(self.id, entry.ticket, held.size());
            }
            return Fate::Held;
        }
        let hits = line.hits.load(Ordering::Relaxed);
        let (waits, left) = match queue {
            Queue::Small => (hits > 1, 0),
            Queue::Main => (hits > 0, hits.saturating_sub(1)),
        };
        if waits {
            line.hits.store(left, Ordering::Relaxed);
            return Fate::Again;
        }
        lines
            .take(entry.hash, Some(entry.ticket))
            .map_or(Fate::Unknown, Fate::Gone)
    }

    pub(super) fn weigh(&self, line: &Line, held: &Held) {
        if let Some(ticket) = line.ticket {
            self.budget.reweigh(self.id, ticket, held.size());
        }
    }

    pub(super) fn held_bytes(&self) -> usize {
        let lines = self.lines();
        let held = lines
            .iter()
            .map(|line| line.held().size())
            .fold(0, usize::saturating_add);
        held.saturating_add(self.memory.changes_size())
    }

    pub(super) const fn memory(&self) -> &Memory {
        &self.memory
    }

    pub(super) fn change(
        &self,
        from: (&Arc<Shared>, &str),
        to: (&Arc<Shared>, &str),
    ) -> Option<Arc<Shared>> {
        let weigh = |bytes| self.weigh_changes(bytes);
        let change = self.memory.change(from, to, &weigh);
        self.budget.stay_within();
        if self.budget.bytes_used() > self.budget.limit && self.budget.is_shelf_over_share(self.id)
        {
            self.let_changes_go(true);
        }
        change
    }

    fn is_empty(&self) -> bool {
        self.lines().is_empty()
    }

    fn let_changes_go(&self, all: bool) {
        let weigh = |bytes| self.weigh_changes(bytes);
        self.memory.let_changes_go(all, &weigh);
    }

    fn weigh_changes(&self, bytes: usize) {
        if let Some(ticket) = self.changes {
            self.budget.reweigh(self.id, ticket, bytes);
        }
    }
}

fn place(parts: [&str; 3]) -> u64 {
    let digest = parts.into_iter().fold(Sha256::new(), |digest, part| {
        let length = u64::try_from(part.len()).unwrap_or(u64::MAX);
        digest.chain_update(length.to_le_bytes()).chain_update(part)
    });
    let digest: [u8; 32] = digest.finalize().into();
    digest.first_chunk().copied().map_or(0, u64::from_le_bytes)
}

impl Deref for Pinned {
    type Target = Line;

    fn deref(&self) -> &Line {
        if matches!(self.pin, Pin::Detached { .. })
            && let Ok(mut held) = self.line.held.try_lock()
            && held.answers.len() > 1
        {
            held.keep_latest();
        }
        &self.line
    }
}

impl Drop for Pin {
    fn drop(&mut self) {
        match self {
            Self::Resident {
                hash,
                ticket,
                shelf,
            } => shelf.unpin(*hash, *ticket),
            Self::Detached { shelf } => shelf.let_changes_go(false),
        }
    }
}

impl Drop for Shelf {
    fn drop(&mut self) {
        let lines = self.lines.get_mut().unwrap_or_else(PoisonError::into_inner);
        let mut queues = self.budget.queues();
        let mut freed = 0_usize;
        let tickets = lines.iter().filter_map(|line| line.ticket);
        for ticket in tickets.chain(self.changes) {
            if let Some(before) = Ledger::forget(&mut queues.ledger, ticket) {
                queues.debit_shelf(self.id, before);
                freed = freed.saturating_add(before);
            }
        }
        if freed > 0 {
            queues.trimmed = queues.trimmed.saturating_sub(freed);
        }
        if queues.shelf_bytes(self.id) == 0 {
            queues.shelves.remove(&self.id);
        }
        queues.remembered.retain(|(id, _)| *id != self.id);
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod laws {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use hegel::generators as gs;

    use super::{HeldBudget, MAX_LINES, Pin, Pinned, Question, Shelf};
    use crate::live::{Access, Answer, Reply};
    use crate::policy::LocalActor;

    fn asked(pick: usize) -> Question {
        let role = |name: &str| vec![name.to_owned()];
        let actor = match pick % 4 {
            0 => None,
            1 => Some(LocalActor::new("user:ana", role("viewer"))),
            2 => Some(LocalActor::new("user:ana", role("member"))),
            _ => Some(LocalActor::new("user:ben", role("viewer"))),
        };
        Question {
            pathname: "/v1/objects/demo.Row".to_owned(),
            query: String::new(),
            fields: (pick > 3).then(|| ["held".to_owned()].into()),
            access: Access::unchecked(actor),
        }
    }

    fn distinct_question(index: usize) -> Question {
        Question {
            pathname: "/v1/objects/demo.Row".to_owned(),
            query: format!("page={index}"),
            fields: None,
            access: Access::unchecked(None),
        }
    }

    fn record_body(shelf: &Shelf, pinned: &Pinned, version: usize, padding: usize) -> Arc<Answer> {
        let filler = "x".repeat(padding);
        let reply = Reply {
            status: 200,
            body: format!(r#"{{"items":[{{"id":"r1","v":{version},"pad":"{filler}"}}]}}"#),
            marked: false,
        };
        let line: &super::Line = pinned;
        let answer = Arc::new(Answer::new(reply, &line.question, (0, shelf.memory())));
        let mut held = line.held();
        held.keep(&answer);
        shelf.weigh(line, &held);
        drop(held);
        shelf.budget().stay_within();
        answer
    }

    fn cache_diff(shelf: &Shelf, from: &Answer, to: &Answer) {
        if let Some((before, after)) = from.body().zip(to.body()) {
            let _cached = shelf.change((&from.tail, before), (&to.tail, after));
        }
    }

    fn assert_accounting(budget: &HeldBudget, shelves: &[Arc<Shelf>]) {
        assert_eq!(budget.shelf_bytes_sum(), budget.bytes_used());
        let mut total = 0_usize;
        for shelf in shelves {
            let held = shelf.held_bytes();
            assert_eq!(budget.shelf_bytes(shelf.id), held);
            let lines = shelf.lines();
            let actual_count = lines
                .buckets
                .values()
                .map(Vec::len)
                .fold(0, usize::saturating_add);
            assert_eq!(lines.count(), actual_count);
            assert!(lines.count() <= MAX_LINES);
            total = total.saturating_add(held);
        }
        assert_eq!(budget.bytes_used(), total);
    }

    #[hegel::test(crate::hegel_cases(200))]
    fn questions_in_one_place_keep_their_own_answers(tc: hegel::TestCase) {
        let shelf = Shelf::new(Arc::new(HeldBudget::new(1 << 20)));
        let mut pages = Vec::new();
        for _ in 0..tc.draw(crate::ints(2_usize, 12)) {
            let pick = tc.draw(crate::ints(0_usize, 7));
            let page = shelf.line(asked(pick), 0);
            assert!(
                page.question == asked(pick),
                "one person was given another question's page"
            );
            for (other, earlier) in &pages {
                let earlier: &super::Pinned = earlier;
                assert_eq!(Arc::ptr_eq(&page.line, &earlier.line), *other == pick);
            }
            pages.push((pick, page));
        }
        assert_eq!(shelf.lines().len(), 1);
    }

    #[hegel::test(crate::hegel_cases(25))]
    fn pinned_overflow_stays_within_max_lines_and_budget(tc: hegel::TestCase) {
        let extra = tc.draw(crate::ints(1_usize, 64));
        let budget = Arc::new(HeldBudget::new(64 * 1_024 * 1_024));
        let shelf = Shelf::new(Arc::clone(&budget));
        let mut resident = Vec::with_capacity(MAX_LINES);
        for index in 0..MAX_LINES {
            let pinned = shelf.line(distinct_question(index), u64::try_from(index).unwrap_or(0));
            assert!(matches!(pinned.pin, Pin::Resident { .. }));
            resident.push(pinned);
        }
        assert_eq!(shelf.lines().count(), MAX_LINES);
        let resident_bytes = budget.bytes_used();
        assert_eq!(resident_bytes, shelf.held_bytes());

        let existing_index = tc.draw(crate::ints(0_usize, MAX_LINES.saturating_sub(1)));
        let shared = shelf.line(distinct_question(existing_index), 0);
        if let Some(original) = resident.get(existing_index) {
            assert!(Arc::ptr_eq(&shared.line, &original.line));
        }
        drop(shared);

        let mut overflow = Vec::with_capacity(extra);
        for offset in 0..extra {
            let index = MAX_LINES.saturating_add(offset);
            let pinned = shelf.line(distinct_question(index), u64::try_from(index).unwrap_or(0));
            assert!(matches!(pinned.pin, Pin::Detached { .. }));
            assert_eq!(shelf.lines().count(), MAX_LINES);
            assert!(budget.in_use().entries <= MAX_LINES);
            assert_eq!(budget.bytes_used(), resident_bytes);
            overflow.push(pinned);
        }

        if let Some(detached) = overflow.first() {
            for version in 0..5_usize {
                let _answer = record_body(&shelf, detached, version, 64);
            }
            let detached_line: &super::Line = detached;
            assert!(detached_line.held().answers.len() <= 1);
            assert_eq!(budget.bytes_used(), resident_bytes);
        }

        drop(overflow);
        assert_accounting(&budget, std::slice::from_ref(&shelf));
        assert_eq!(budget.bytes_used(), resident_bytes);

        drop(resident);
        drop(shelf);
        assert_eq!(budget.bytes_used(), 0);
        assert_eq!(budget.shelf_bytes_sum(), 0);
        assert_eq!(budget.in_use().entries, 0);

        let tight_limit = tc.draw(crate::ints(2_000_usize, 6_000));
        let tight_budget = Arc::new(HeldBudget::new(tight_limit));
        let tight_shelf = Shelf::new(Arc::clone(&tight_budget));
        let mut pinned = Vec::new();
        let mut saw_detached = false;
        for index in 0..32_usize {
            let page =
                tight_shelf.line(distinct_question(index), u64::try_from(index).unwrap_or(0));
            let is_detached = matches!(page.pin, Pin::Detached { .. });
            if is_detached {
                saw_detached = true;
            }
            let _answer = record_body(&tight_shelf, &page, index, 600);
            assert_accounting(&tight_budget, std::slice::from_ref(&tight_shelf));
            pinned.push(page);
        }
        assert!(saw_detached);
        assert!(tight_shelf.lines().count() < 32);
        drop(pinned);
        assert!(tight_budget.bytes_used() <= tight_limit);
        drop(tight_shelf);
        assert_eq!(tight_budget.bytes_used(), 0);
        assert_eq!(tight_budget.shelf_bytes_sum(), 0);
    }

    #[hegel::test(crate::hegel_cases(100))]
    fn per_shelf_bytes_match_ledger_across_arbitrary_operations(tc: hegel::TestCase) {
        let limit = tc.draw(crate::ints(1_500_usize, 24_000));
        let budget = Arc::new(HeldBudget::new(limit));
        let shelf_count = tc.draw(crate::ints(2_usize, 4));
        let mut shelves: Vec<Arc<Shelf>> = (0..shelf_count)
            .map(|_| Shelf::new(Arc::clone(&budget)))
            .collect();
        let mut pins: Vec<Vec<(Pinned, Option<Arc<Answer>>)>> =
            (0..shelf_count).map(|_| Vec::new()).collect();
        let steps = tc.draw(crate::ints(10_usize, 60));

        for step in 0..steps {
            let op = tc.draw(crate::ints(0_u8, 6));
            let which = tc
                .draw(crate::ints(0_usize, shelves.len().saturating_sub(1)))
                .min(shelves.len().saturating_sub(1));
            match op {
                0..=2 => {
                    if let (Some(shelf), Some(shelf_pins)) =
                        (shelves.get(which), pins.get_mut(which))
                    {
                        let key = tc.draw(crate::ints(0_usize, 15));
                        let pinned =
                            shelf.line(distinct_question(key), u64::try_from(step).unwrap_or(0));
                        let pad = tc.draw(crate::ints(16_usize, 512));
                        let answer = record_body(shelf, &pinned, step, pad);
                        if tc.draw(gs::booleans()) {
                            shelf_pins.push((pinned, Some(answer)));
                        }
                    }
                }
                3 => {
                    if let (Some(shelf), Some(shelf_pins)) =
                        (shelves.get(which), pins.get_mut(which))
                        && !shelf_pins.is_empty()
                    {
                        let pick =
                            tc.draw(crate::ints(0_usize, shelf_pins.len().saturating_sub(1)));
                        if let Some((pinned, prev)) = shelf_pins.get_mut(pick) {
                            let pad = tc.draw(crate::ints(16_usize, 512));
                            let next = record_body(shelf, pinned, step.saturating_add(1), pad);
                            if let Some(before) = prev.as_ref() {
                                cache_diff(shelf, before, &next);
                            }
                            *prev = Some(next);
                        }
                    }
                }
                4 => {
                    if let Some(shelf_pins) = pins.get_mut(which)
                        && !shelf_pins.is_empty()
                    {
                        let pick =
                            tc.draw(crate::ints(0_usize, shelf_pins.len().saturating_sub(1)));
                        shelf_pins.swap_remove(pick);
                    }
                }
                5 => {
                    budget.stay_within();
                }
                _ => {
                    if shelves.len() > 1 {
                        pins.swap_remove(which);
                        shelves.swap_remove(which);
                    } else {
                        shelves.push(Shelf::new(Arc::clone(&budget)));
                        pins.push(Vec::new());
                    }
                }
            }
            assert_accounting(&budget, &shelves);
        }

        for shelf_pins in &mut pins {
            shelf_pins.clear();
        }
        assert_accounting(&budget, &shelves);
        assert!(budget.bytes_used() <= limit);

        drop(pins);
        drop(shelves);
        assert_eq!(budget.bytes_used(), 0);
        assert_eq!(budget.shelf_bytes_sum(), 0);
        assert_eq!(budget.in_use().entries, 0);
    }

    #[hegel::test(crate::hegel_cases(100))]
    fn noisy_tenant_evicts_before_innocent_tenant_lines_and_changes(tc: hegel::TestCase) {
        let limit = tc.draw(crate::ints(16_000_usize, 40_000));
        let innocent_count = tc.draw(crate::ints(1_usize, 3));
        let pinned_flood = tc.draw(gs::booleans());
        let budget = Arc::new(HeldBudget::new(limit));
        let innocent = Shelf::new(Arc::clone(&budget));
        let noisy = Shelf::new(Arc::clone(&budget));

        let mut innocent_ptrs = Vec::with_capacity(innocent_count);
        for index in 0..innocent_count {
            let page = innocent.line(distinct_question(index), u64::try_from(index).unwrap_or(0));
            let first = record_body(&innocent, &page, 1, 48);
            let second = record_body(&innocent, &page, 2, 48);
            cache_diff(&innocent, &first, &second);
            innocent_ptrs.push((index, Arc::as_ptr(&page.line)));
        }
        let innocent_lines_before = innocent.lines().count();
        let innocent_changes_before = innocent.memory().changes_size();
        let innocent_bytes_before = innocent.held_bytes();
        assert_eq!(innocent_lines_before, innocent_count);
        assert!(innocent_changes_before > 0);
        assert!(innocent_bytes_before.saturating_mul(2) < limit);

        let mut noisy_pins = Vec::new();
        for index in 0..40_usize {
            let page = noisy.line(
                distinct_question(index.saturating_add(1_000)),
                u64::try_from(index.saturating_add(100)).unwrap_or(100),
            );
            let first = record_body(&noisy, &page, index.saturating_mul(2), 1_200);
            let second = record_body(
                &noisy,
                &page,
                index.saturating_mul(2).saturating_add(1),
                1_200,
            );
            cache_diff(&noisy, &first, &second);
            if pinned_flood {
                noisy_pins.push(page);
            }
        }
        budget.stay_within();

        assert_accounting(&budget, &[Arc::clone(&innocent), Arc::clone(&noisy)]);
        assert_eq!(innocent.lines().count(), innocent_lines_before);
        assert_eq!(innocent.memory().changes_size(), innocent_changes_before);
        assert_eq!(innocent.held_bytes(), innocent_bytes_before);
        for (index, expected_ptr) in &innocent_ptrs {
            let reopened = innocent.line(distinct_question(*index), 999);
            assert_eq!(Arc::as_ptr(&reopened.line), *expected_ptr);
        }

        if pinned_flood {
            assert!(noisy.lines().count() < 40);
            assert!(budget.bytes_used() <= limit || noisy.memory().changes_size() == 0);
            if let Some(first_noisy) = noisy_pins.first() {
                let before_huge = record_body(&noisy, first_noisy, 900, limit);
                let after_huge = record_body(&noisy, first_noisy, 901, limit);
                cache_diff(&noisy, &before_huge, &after_huge);
                budget.stay_within();
                assert!(budget.bytes_used() > limit);
                assert_eq!(noisy.memory().changes_size(), 0);
                assert_eq!(innocent.lines().count(), innocent_lines_before);
                assert_eq!(innocent.memory().changes_size(), innocent_changes_before);
                assert_eq!(innocent.held_bytes(), innocent_bytes_before);
            }
        } else {
            assert!(budget.bytes_used() <= limit);
        }

        drop(noisy_pins);
        assert_accounting(&budget, &[Arc::clone(&innocent), Arc::clone(&noisy)]);
        assert!(budget.bytes_used() <= limit);
        assert_eq!(innocent.lines().count(), innocent_lines_before);
        assert_eq!(innocent.memory().changes_size(), innocent_changes_before);

        drop((innocent, noisy));
        assert_eq!(budget.bytes_used(), 0);
        assert_eq!(budget.shelf_bytes_sum(), 0);
        assert_eq!(budget.in_use().entries, 0);
    }

    #[hegel::test(crate::hegel_cases(40))]
    fn multi_tenant_pinned_burst_protects_innocent_tenant(tc: hegel::TestCase) {
        let limit = tc.draw(crate::ints(12_000_usize, 28_000));
        let noisy_tenants = tc.draw(crate::ints(2_usize, 4));
        let budget = Arc::new(HeldBudget::new(limit));
        let innocent = Shelf::new(Arc::clone(&budget));
        let innocent_page = innocent.line(distinct_question(0), 1);
        let first = record_body(&innocent, &innocent_page, 1, 32);
        let second = record_body(&innocent, &innocent_page, 2, 32);
        cache_diff(&innocent, &first, &second);
        let innocent_ptr = Arc::as_ptr(&innocent_page.line);
        drop(innocent_page);
        let innocent_changes = innocent.memory().changes_size();
        assert!(innocent_changes > 0);

        let noisy: Vec<Arc<Shelf>> = (0..noisy_tenants)
            .map(|_| Shelf::new(Arc::clone(&budget)))
            .collect();
        let mut noisy_pins = Vec::new();
        for (tenant_idx, shelf) in noisy.iter().enumerate() {
            for page_idx in 0..12_usize {
                let id = tenant_idx.saturating_mul(100).saturating_add(page_idx);
                let page = shelf.line(distinct_question(id), u64::try_from(id).unwrap_or(0));
                let initial = record_body(shelf, &page, 1, 900);
                let updated = record_body(shelf, &page, 2, 900);
                cache_diff(shelf, &initial, &updated);
                noisy_pins.push(page);
            }
        }
        budget.stay_within();

        let mut all = vec![Arc::clone(&innocent)];
        all.extend(noisy.iter().map(Arc::clone));
        assert_accounting(&budget, &all);
        assert_eq!(innocent.lines().count(), 1);
        assert_eq!(innocent.memory().changes_size(), innocent_changes);
        let reopened = innocent.line(distinct_question(0), 999);
        assert_eq!(Arc::as_ptr(&reopened.line), innocent_ptr);
        drop(reopened);

        drop(noisy_pins);
        assert_accounting(&budget, &all);
        assert!(budget.bytes_used() <= limit);
        assert_eq!(innocent.lines().count(), 1);
        assert_eq!(innocent.memory().changes_size(), innocent_changes);
        drop(all);
        drop(noisy);
        drop(innocent);
        assert_eq!(budget.bytes_used(), 0);
        assert_eq!(budget.shelf_bytes_sum(), 0);
    }

    #[hegel::test(crate::hegel_cases(40))]
    fn concurrent_threads_preserve_accounting_and_limit(tc: hegel::TestCase) {
        let concurrent_limit = tc.draw(crate::ints(3_000_usize, 14_000));
        let concurrent_budget = Arc::new(HeldBudget::new(concurrent_limit));
        let plans: Vec<Vec<(u8, usize, usize)>> = (0..4_usize)
            .map(|_| {
                (0..tc.draw(crate::ints(8_usize, 28)))
                    .map(|_| {
                        (
                            tc.draw(crate::ints(0_u8, 4)),
                            tc.draw(crate::ints(0_usize, 11)),
                            tc.draw(crate::ints(32_usize, 600)),
                        )
                    })
                    .collect()
            })
            .collect();
        let shelves: Vec<Arc<Shelf>> = (0..4_usize)
            .map(|_| Shelf::new(Arc::clone(&concurrent_budget)))
            .collect();
        std::thread::scope(|scope| {
            for (shelf, plan) in shelves.iter().zip(&plans) {
                scope.spawn(move || {
                    let mut held_pins: Vec<(Pinned, Option<Arc<Answer>>)> = Vec::new();
                    for (step, (action, key, pad)) in plan.iter().enumerate() {
                        match action {
                            0 | 1 => {
                                let pinned = shelf.line(
                                    distinct_question(*key),
                                    u64::try_from(step).unwrap_or(0),
                                );
                                let answer = record_body(shelf, &pinned, step, *pad);
                                held_pins.push((pinned, Some(answer)));
                            }
                            2 if !held_pins.is_empty() => {
                                let idx = key.checked_rem(held_pins.len()).unwrap_or(0);
                                if let Some((pinned, prev)) = held_pins.get_mut(idx) {
                                    let next =
                                        record_body(shelf, pinned, step.saturating_add(1), *pad);
                                    if let Some(before) = prev.as_ref() {
                                        cache_diff(shelf, before, &next);
                                    }
                                    *prev = Some(next);
                                }
                            }
                            3 if !held_pins.is_empty() => {
                                let idx = key.checked_rem(held_pins.len()).unwrap_or(0);
                                held_pins.swap_remove(idx);
                            }
                            _ => shelf.budget().stay_within(),
                        }
                    }
                    held_pins.clear();
                });
            }
        });
        assert_accounting(&concurrent_budget, &shelves);
        assert!(concurrent_budget.bytes_used() <= concurrent_limit);
        drop(shelves);
        assert_eq!(concurrent_budget.bytes_used(), 0);
        assert_eq!(concurrent_budget.shelf_bytes_sum(), 0);
        assert_eq!(concurrent_budget.in_use().entries, 0);
    }

    struct StubCell {
        head: AtomicU64,
        padding: usize,
    }

    impl crate::live::LiveCell for StubCell {
        fn now_ms(&self) -> u64 {
            self.head.load(Ordering::Acquire).saturating_mul(1_000)
        }

        fn head(&self) -> u64 {
            self.head.load(Ordering::Acquire)
        }

        fn rules(&self) -> crate::live::Rules {
            crate::live::Rules {
                cell: "stub".to_owned(),
                policy: None,
                model: Some(1),
            }
        }

        fn written_between(
            &self,
            _after: u64,
            _through: u64,
        ) -> Option<Vec<(u64, crate::live::Written)>> {
            None
        }

        fn ask(&self, question: &Question) -> Reply {
            let seq = self.head();
            let pad = "a".repeat(self.padding);
            let query = &question.query;
            Reply {
                status: 200,
                body: format!(r#"{{"items":[{{"id":"{query}","seq":{seq},"pad":"{pad}"}}]}}"#),
                marked: false,
            }
        }

        fn admits(&self, _actor: Option<&LocalActor>) -> Result<(), crate::refusal::Refusal> {
            Ok(())
        }

        fn revocation_epoch(&self, _person: &str) -> Option<u64> {
            Some(0)
        }

        fn newest_end_of_sign_ins(&self) -> Option<u64> {
            Some(0)
        }
    }

    #[hegel::test(crate::hegel_cases(40))]
    fn live_session_serves_detached_overflow_subscriptions_without_leaking(tc: hegel::TestCase) {
        let limit = tc.draw(crate::ints(2_500_usize, 6_000));
        let sub_count = tc.draw(crate::ints(8_usize, 18));
        let budget = Arc::new(HeldBudget::new(limit));
        let reads = crate::live::LiveReads::within(Arc::clone(&budget));
        let cell = StubCell {
            head: AtomicU64::new(1),
            padding: 700,
        };
        let mut session =
            crate::live::LiveSession::opening(Some(crate::live::CHANGES_PROTOCOL), None);

        for idx in 0..sub_count {
            let ask = serde_json::json!({
                "type": "subscribe",
                "id": format!("s{idx}"),
                "path": format!("/v1/objects/demo.Row?page={idx}")
            })
            .to_string();
            let out = session.receive(&reads, &cell, &ask);
            let saw_snapshot = out.iter().any(|item| {
                matches!(item, crate::live::Outgoing::Message(text) if text.to_string().contains(r#""type":"snapshot""#))
            });
            assert!(saw_snapshot);
            assert_eq!(budget.bytes_used(), reads.held_bytes());
            assert_eq!(budget.shelf_bytes_sum(), budget.bytes_used());
        }

        for next_seq in 2..=4_u64 {
            cell.head.store(next_seq, Ordering::Release);
            reads.committed(&cell, None);
            let out = session.pulse(&reads, &cell);
            let delivered = out
                .iter()
                .filter(|item| {
                    matches!(item, crate::live::Outgoing::Message(text) if {
                        let rendered = text.to_string();
                        rendered.contains(r#""type":"change""#)
                            || rendered.contains(r#""type":"snapshot""#)
                    })
                })
                .count();
            assert_eq!(delivered, sub_count);
            assert_eq!(budget.bytes_used(), reads.held_bytes());
            assert_eq!(budget.shelf_bytes_sum(), budget.bytes_used());
        }

        drop(session);
        assert_eq!(budget.bytes_used(), reads.held_bytes());
        assert_eq!(budget.shelf_bytes_sum(), budget.bytes_used());
        assert!(budget.bytes_used() <= limit);

        drop(reads);
        assert_eq!(budget.bytes_used(), 0);
        assert_eq!(budget.shelf_bytes_sum(), 0);
        assert_eq!(budget.in_use().entries, 0);
    }
}
