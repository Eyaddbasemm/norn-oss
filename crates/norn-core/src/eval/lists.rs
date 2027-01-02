use std::cmp::Ordering;
use std::collections::BTreeMap;

use norn_ir::v2::core::ListQuery;
use norn_ir::v2::idx::ValueId;

use super::{CompiledBlock, FrameSlot, Machine, Stop, Value};

const DUPLICATE: usize = usize::MAX;

#[derive(Clone, Copy, PartialOrd, Ord, PartialEq, Eq)]
pub(super) enum Atom<'a> {
    Bool(bool),
    Int(i64),
    Text(&'a str),
}

enum SmallKey<'a> {
    One(Atom<'a>),
    Many(Box<[Atom<'a>]>),
}

impl<'a> SmallKey<'a> {
    #[inline]
    fn as_slice(&self) -> &[Atom<'a>] {
        match self {
            Self::One(atom) => std::slice::from_ref(atom),
            Self::Many(atoms) => atoms,
        }
    }
}

impl PartialEq for SmallKey<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::One(a), Self::One(b)) => a == b,
            (Self::One(a), Self::Many(b)) => std::slice::from_ref(a) == b.as_ref(),
            (Self::Many(a), Self::One(b)) => a.as_ref() == std::slice::from_ref(b),
            (Self::Many(a), Self::Many(b)) => a == b,
        }
    }
}

impl Eq for SmallKey<'_> {}

impl PartialOrd for SmallKey<'_> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SmallKey<'_> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::One(a), Self::One(b)) => a.cmp(b),
            (Self::One(a), Self::Many(b)) => std::slice::from_ref(a).cmp(b),
            (Self::Many(a), Self::One(b)) => a.as_ref().cmp(std::slice::from_ref(b)),
            (Self::Many(a), Self::Many(b)) => a.cmp(b),
        }
    }
}

#[derive(Clone, Copy)]
enum LookupHit {
    Missing,
    Ambiguous,
    Unique(usize),
}

enum IndexKind<'a> {
    Ints(Vec<(i64, usize)>),
    Texts(Vec<(&'a str, usize)>),
    Keys(Vec<(SmallKey<'a>, Option<usize>)>),
}

pub(super) struct Index<'a>(IndexKind<'a>);

#[inline]
const fn decode_raw(raw: usize) -> LookupHit {
    if raw == DUPLICATE {
        LookupHit::Ambiguous
    } else {
        LookupHit::Unique(raw)
    }
}

#[inline]
const fn decode_opt(slot: Option<usize>) -> LookupHit {
    match slot {
        Some(pos) => LookupHit::Unique(pos),
        None => LookupHit::Ambiguous,
    }
}

impl Index<'_> {
    #[inline]
    const fn len(&self) -> usize {
        match &self.0 {
            IndexKind::Ints(entries) => entries.len(),
            IndexKind::Texts(entries) => entries.len(),
            IndexKind::Keys(entries) => entries.len(),
        }
    }

    #[inline]
    fn get_one(&self, probe: Atom<'_>) -> LookupHit {
        match (&self.0, probe) {
            (IndexKind::Ints(entries), Atom::Int(v)) => {
                let Ok(pos) = entries.binary_search_by_key(&v, |&(k, _)| k) else {
                    return LookupHit::Missing;
                };
                entries
                    .get(pos)
                    .map_or(LookupHit::Missing, |&(_, raw)| decode_raw(raw))
            }
            (IndexKind::Texts(entries), Atom::Text(s)) => {
                let Ok(pos) = entries.binary_search_by_key(&s, |&(k, _)| k) else {
                    return LookupHit::Missing;
                };
                entries
                    .get(pos)
                    .map_or(LookupHit::Missing, |&(_, raw)| decode_raw(raw))
            }
            (IndexKind::Ints(_), Atom::Bool(_) | Atom::Text(_))
            | (IndexKind::Texts(_), Atom::Bool(_) | Atom::Int(_)) => LookupHit::Missing,
            (IndexKind::Keys(entries), atom) => {
                let Ok(pos) = entries.binary_search_by(|(key, _)| match key {
                    SmallKey::One(k) => k.cmp(&atom),
                    SmallKey::Many(ks) => ks.as_ref().cmp(std::slice::from_ref(&atom)),
                }) else {
                    return LookupHit::Missing;
                };
                entries
                    .get(pos)
                    .map_or(LookupHit::Missing, |(_, slot)| decode_opt(*slot))
            }
        }
    }

    #[inline]
    fn get(&self, probe: &[Atom<'_>]) -> LookupHit {
        if let [single] = probe {
            return self.get_one(*single);
        }
        match &self.0 {
            IndexKind::Ints(_) | IndexKind::Texts(_) => LookupHit::Missing,
            IndexKind::Keys(entries) => {
                let Ok(pos) = entries.binary_search_by(|(key, _)| key.as_slice().cmp(probe)) else {
                    return LookupHit::Missing;
                };
                entries
                    .get(pos)
                    .map_or(LookupHit::Missing, |(_, slot)| decode_opt(*slot))
            }
        }
    }
}

#[inline]
fn atom(value: &Value) -> Result<Atom<'_>, Stop> {
    match value {
        Value::Bool(v) => Ok(Atom::Bool(*v)),
        Value::Int(v) => Ok(Atom::Int(*v)),
        Value::Text(v) => Ok(Atom::Text(v)),
        Value::None
        | Value::Some(_)
        | Value::List(_)
        | Value::Record(_)
        | Value::Dec(_)
        | Value::Json(_)
        | Value::Date(_)
        | Value::Duration(_)
        | Value::Instant(_) => Err(Stop::Internal("expected a scalar key")),
    }
}

fn key<'a>(row: &'a Value, fields: &[&str]) -> Result<SmallKey<'a>, Stop> {
    if fields.is_empty() {
        return Ok(SmallKey::One(atom(row)?));
    }
    let Value::Record(members) = row else {
        return Err(Stop::Internal("expected a record key"));
    };
    if let [single] = fields {
        let value = members
            .get(*single)
            .ok_or(Stop::Internal("missing key member"))?;
        return Ok(SmallKey::One(atom(value)?));
    }
    let mut parts = Vec::with_capacity(fields.len());
    for name in fields {
        let value = members
            .get(*name)
            .ok_or(Stop::Internal("missing key member"))?;
        parts.push(atom(value)?);
    }
    Ok(SmallKey::Many(parts.into_boxed_slice()))
}

fn projected(row: &Value, fields: &[String]) -> Result<Value, Stop> {
    let Value::Record(members) = row else {
        return Err(Stop::Internal("expected a selected record"));
    };
    let mut selected = BTreeMap::new();
    for field in fields {
        let value = members
            .get(field)
            .ok_or(Stop::Internal("missing selected member"))?;
        selected.insert(field.clone(), value.clone());
    }
    Ok(Value::Some(Box::new(Value::Record(selected))))
}

fn dedup_pairs<K: Copy + Eq>(entries: &mut Vec<(K, usize)>) {
    if entries.is_empty() {
        return;
    }
    let mut write = 0_usize;
    for read in 1..entries.len() {
        let Some(&entry) = entries.get(read) else {
            break;
        };
        let same = entries.get(write).is_some_and(|&(a, _)| a == entry.0);
        if same {
            if let Some((_, slot)) = entries.get_mut(write) {
                *slot = DUPLICATE;
            }
        } else {
            write = write.saturating_add(1);
            if write != read
                && let Some(dst) = entries.get_mut(write)
            {
                *dst = entry;
            }
        }
    }
    entries.truncate(write.saturating_add(1));
}

fn dedup_keys(entries: &mut Vec<(SmallKey<'_>, Option<usize>)>) {
    if entries.is_empty() {
        return;
    }
    let mut write = 0_usize;
    for read in 1..entries.len() {
        let same = entries
            .get(write)
            .zip(entries.get(read))
            .is_some_and(|((a, _), (b, _))| a == b);
        if same {
            if let Some((_, slot)) = entries.get_mut(write) {
                *slot = None;
            }
        } else {
            write = write.saturating_add(1);
            if write != read {
                entries.swap(write, read);
            }
        }
    }
    entries.truncate(write.saturating_add(1));
}

fn index_one_atom<'a>(
    items: &'a [Value],
    extract: impl Fn(&'a Value) -> Result<Atom<'a>, Stop>,
) -> Result<Index<'a>, Stop> {
    if items.len() == DUPLICATE {
        return Err(Stop::Internal("list length"));
    }
    let Some(first_row) = items.first() else {
        return Ok(Index(IndexKind::Keys(Vec::new())));
    };
    let first = extract(first_row)?;
    match first {
        Atom::Int(first_val) => {
            let mut ints = Vec::with_capacity(items.len());
            ints.push((first_val, 0));
            for (pos, row) in items.iter().enumerate().skip(1) {
                match extract(row)? {
                    Atom::Int(v) => ints.push((v, pos)),
                    other @ (Atom::Bool(_) | Atom::Text(_)) => {
                        let mut keys = Vec::with_capacity(items.len());
                        for (k, p) in ints {
                            keys.push((SmallKey::One(Atom::Int(k)), Some(p)));
                        }
                        keys.push((SmallKey::One(other), Some(pos)));
                        for (rem_pos, rem_row) in
                            items.iter().enumerate().skip(pos.saturating_add(1))
                        {
                            keys.push((SmallKey::One(extract(rem_row)?), Some(rem_pos)));
                        }
                        keys.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
                        dedup_keys(&mut keys);
                        return Ok(Index(IndexKind::Keys(keys)));
                    }
                }
            }
            ints.sort_unstable_by_key(|&(k, _)| k);
            dedup_pairs(&mut ints);
            Ok(Index(IndexKind::Ints(ints)))
        }
        Atom::Text(first_val) => {
            let mut texts = Vec::with_capacity(items.len());
            texts.push((first_val, 0));
            for (pos, row) in items.iter().enumerate().skip(1) {
                match extract(row)? {
                    Atom::Text(s) => texts.push((s, pos)),
                    other @ (Atom::Bool(_) | Atom::Int(_)) => {
                        let mut keys = Vec::with_capacity(items.len());
                        for (k, p) in texts {
                            keys.push((SmallKey::One(Atom::Text(k)), Some(p)));
                        }
                        keys.push((SmallKey::One(other), Some(pos)));
                        for (rem_pos, rem_row) in
                            items.iter().enumerate().skip(pos.saturating_add(1))
                        {
                            keys.push((SmallKey::One(extract(rem_row)?), Some(rem_pos)));
                        }
                        keys.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
                        dedup_keys(&mut keys);
                        return Ok(Index(IndexKind::Keys(keys)));
                    }
                }
            }
            texts.sort_unstable_by_key(|&(k, _)| k);
            dedup_pairs(&mut texts);
            Ok(Index(IndexKind::Texts(texts)))
        }
        Atom::Bool(first_val) => {
            let mut keys = Vec::with_capacity(items.len());
            keys.push((SmallKey::One(Atom::Bool(first_val)), Some(0)));
            for (pos, row) in items.iter().enumerate().skip(1) {
                keys.push((SmallKey::One(extract(row)?), Some(pos)));
            }
            keys.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
            dedup_keys(&mut keys);
            Ok(Index(IndexKind::Keys(keys)))
        }
    }
}

fn index<'a>(items: &'a [Value], fields: &[&str]) -> Result<Index<'a>, Stop> {
    if fields.is_empty() {
        return index_one_atom(items, atom);
    }
    if let [single] = fields {
        let field = *single;
        return index_one_atom(items, move |row| {
            let Value::Record(members) = row else {
                return Err(Stop::Internal("expected a record key"));
            };
            let value = members
                .get(field)
                .ok_or(Stop::Internal("missing key member"))?;
            atom(value)
        });
    }
    let mut entries = Vec::with_capacity(items.len());
    for (position, row) in items.iter().enumerate() {
        entries.push((key(row, fields)?, Some(position)));
    }
    entries.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
    dedup_keys(&mut entries);
    Ok(Index(IndexKind::Keys(entries)))
}

fn probe_value(by_key: &Index<'_>, value: &Value) -> Result<LookupHit, Stop> {
    if let Value::Record(members) = value {
        match members.len() {
            0 => Ok(by_key.get(&[])),
            1 => {
                let single = members
                    .values()
                    .next()
                    .ok_or(Stop::Internal("missing key member"))?;
                Ok(by_key.get_one(atom(single)?))
            }
            len if len <= 8 => {
                let mut buf = [Atom::Bool(false); 8];
                for (slot, member) in buf.iter_mut().zip(members.values()) {
                    *slot = atom(member)?;
                }
                let slice = buf.get(..len).ok_or(Stop::Internal("key probe slice"))?;
                Ok(by_key.get(slice))
            }
            _ => {
                let parts = members.values().map(atom).collect::<Result<Vec<_>, _>>()?;
                Ok(by_key.get(&parts))
            }
        }
    } else {
        Ok(by_key.get_one(atom(value)?))
    }
}

fn answer_query(
    by_key: &Index<'_>,
    items: &[Value],
    query: &ListQuery,
    probe: Option<&Value>,
) -> Result<Value, Stop> {
    if matches!(query, ListQuery::DistinctCount { .. }) {
        return i64::try_from(by_key.len())
            .map(Value::Int)
            .map_err(|_overflow| Stop::Internal("key count"));
    }
    let value = probe.ok_or(Stop::Internal("missing list operand"))?;
    let found = probe_value(by_key, value)?;
    if let ListQuery::Lookup { select, .. } = query {
        return match found {
            LookupHit::Unique(pos) => projected(
                items.get(pos).ok_or(Stop::Internal("lookup position"))?,
                select,
            ),
            LookupHit::Missing | LookupHit::Ambiguous => Ok(Value::None),
        };
    }
    Ok(Value::Bool(!matches!(found, LookupHit::Missing)))
}

impl<'a> Machine<'a> {
    pub(super) fn list_query(
        &mut self,
        at: ValueId,
        list: usize,
        query: &ListQuery,
        operand: Option<usize>,
        per_item: u64,
    ) -> Result<Value, Stop> {
        let slot = || operand.ok_or(Stop::Internal("missing list operand"));
        if matches!(query, ListQuery::At { .. }) {
            let Value::List(items) = self.get_slot(list)? else {
                return Err(Stop::Internal("expected a list"));
            };
            let Value::Int(position) = self.get_slot(slot()?)? else {
                return Err(Stop::Internal("expected a list position"));
            };
            return Ok(usize::try_from(*position)
                .ok()
                .and_then(|pos| items.get(pos))
                .map_or(Value::None, |v| Value::Some(Box::new(v.clone()))));
        }
        let Some(Value::List(items)) = self.borrowed_slot_ref(list) else {
            return Err(Stop::Internal("index needs a stable input"));
        };
        if let Some(position) = operand {
            self.materialize_slot(position)?;
        }
        if let Some(by_key) = self.indexes.get(&at) {
            let probe = match operand {
                Some(position) => Some(self.get_slot(position)?),
                None => None,
            };
            return answer_query(by_key, items, query, probe);
        }
        let count =
            u64::try_from(items.len()).map_err(|_overflow| Stop::Internal("list length"))?;
        self.charge(per_item.saturating_mul(count))?;
        let fields: Vec<&str> = if let ListQuery::DistinctCount { fields } = query {
            fields.iter().map(String::as_str).collect()
        } else if let Value::Record(members) = self.get_slot(slot()?)? {
            members.keys().map(String::as_str).collect()
        } else {
            Vec::new()
        };
        let indexed = index(items, &fields)?;
        let probe = match operand {
            Some(position) => Some(self.get_slot(position)?),
            None => None,
        };
        let answer = answer_query(&indexed, items, query, probe)?;
        self.indexes.insert(at, indexed);
        Ok(answer)
    }

    pub(super) fn agree_by(
        &mut self,
        list: usize,
        fields: &[String],
        elem: usize,
        step: &'a CompiledBlock,
        per_item: u64,
    ) -> Result<Value, Stop> {
        let Some(Value::List(items)) = self.borrowed_slot_ref(list) else {
            return Err(Stop::Internal("group agreement needs a stable input"));
        };
        let names: Vec<_> = fields.iter().map(String::as_str).collect();
        let mut labels = BTreeMap::new();
        let mut agrees = true;
        let slot = u16::try_from(self.fold_borrows.len())
            .map_err(|_overflow| Stop::Internal("group depth"))?;
        for item in items {
            self.charge(per_item)?;
            self.fold_borrows.push(item);
            self.set_slot(elem, FrameSlot::FoldBorrow(slot))?;
            let result = self.block(step)?;
            let label = self
                .slot_into_value(result)
                .ok_or(Stop::Internal("missing group label"))?;
            self.fold_borrows.pop();
            if let Value::Some(label) = label {
                match labels.entry(key(item, &names)?) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(label);
                    }
                    std::collections::btree_map::Entry::Occupied(entry) => {
                        agrees &= *entry.get() == label;
                    }
                }
            } else if label != Value::None {
                return Err(Stop::Internal("expected an optional group label"));
            }
        }
        Ok(Value::Bool(agrees))
    }
}
