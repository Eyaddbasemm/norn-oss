use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::Arc;

use super::{Cell, SortDirection, ViewIrV2, compare, sort_keys};

type Keys = Arc<[(usize, SortDirection)]>;

struct Ranked {
    keys: Keys,
    ordinal: usize,
    cells: Vec<Cell>,
}

impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> Ordering {
        compare(&self.keys, &self.cells, &other.cells)
            .then_with(|| self.ordinal.cmp(&other.ordinal))
    }
}

impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Ranked {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Ranked {}

enum Retained {
    First(Vec<Vec<Cell>>),
    Ordered {
        keys: Keys,
        heap: BinaryHeap<Ranked>,
    },
}

pub(super) struct Best {
    limit: usize,
    seen: usize,
    retained: Retained,
}

impl Best {
    pub(super) fn new(view: &ViewIrV2, limit: u32) -> Self {
        let keys = sort_keys(view);
        let retained = if keys.is_empty() {
            Retained::First(Vec::new())
        } else {
            Retained::Ordered {
                keys: keys.into(),
                heap: BinaryHeap::new(),
            }
        };
        Self {
            limit: usize::try_from(limit).unwrap_or(usize::MAX),
            seen: 0,
            retained,
        }
    }

    pub(super) fn exceeds(&self, bound: usize) -> bool {
        self.seen.min(self.limit) > bound
    }

    pub(super) fn push(&mut self, cells: Vec<Cell>) {
        let ordinal = self.seen;
        self.seen = self.seen.saturating_add(1);
        match &mut self.retained {
            Retained::First(first) => {
                if first.len() < self.limit {
                    first.push(cells);
                }
            }
            Retained::Ordered { keys, heap } => {
                if heap.len() < self.limit {
                    heap.push(Ranked {
                        keys: Arc::clone(keys),
                        ordinal,
                        cells,
                    });
                } else if let Some(mut worst) = heap.peek_mut()
                    && compare(keys, &cells, &worst.cells).is_lt()
                {
                    worst.cells = cells;
                    worst.ordinal = ordinal;
                }
            }
        }
    }

    pub(super) fn sorted(self) -> Vec<Vec<Cell>> {
        match self.retained {
            Retained::First(first) => first,
            Retained::Ordered { heap, .. } => heap
                .into_sorted_vec()
                .into_iter()
                .map(|rank| rank.cells)
                .collect(),
        }
    }
}
