#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

pub enum Scalar {
    Bit(bool),
    Integer(int),
    Units(int),
    Variant(Seq<u8>),
    Text(Seq<u8>),
    Absent,
}

pub struct Cell {
    pub depth: nat,
    pub value: Scalar,
}

pub enum Pattern {
    Wild(nat),
    Literal(Cell),
    Members(nat, Set<Scalar>),
    Interval(nat, int, int),
}

pub struct Arm {
    pub pats: Seq<Pattern>,
    pub guarded: bool,
}

pub enum Policy { First, Unique, Collect }

pub type Region = Seq<Set<Cell>>;

pub struct Table {
    pub columns: Region,
    pub arms: Seq<Arm>,
    pub policy: Policy,
}

pub struct Row {
    pub values: Seq<Cell>,
    pub guards: Set<int>,
}

pub enum Node {
    Leaf(Option<int>),
    Guard(int, int),
    Test(int, Map<int, int>),
    Collect(Seq<(int, bool)>),
}

pub struct Tree {
    pub encoders: Seq<Map<Cell, int>>,
    pub nodes: Seq<Node>,
    pub root: int,
    pub collect: bool,
}

pub open spec fn holds(p: Pattern, x: Cell) -> bool {
    match p {
        Pattern::Wild(d) => x.depth >= d,
        Pattern::Literal(y) => x == y,
        Pattern::Members(d, s) => x.depth == d && s.contains(x.value),
        Pattern::Interval(d, lo, hi) => x.depth == d && match x.value {
            Scalar::Integer(n) => lo <= n <= hi,
            Scalar::Units(n) => lo <= n <= hi,
            _ => false,
        },
    }
}

pub open spec fn inside(b: Region, r: Row) -> bool {
    r.values.len() == b.len()
    && forall|c: int| 0 <= c < b.len() ==> b[c].contains(r.values[c])
}

pub open spec fn fits(a: Arm, r: Row) -> bool {
    a.pats.len() == r.values.len()
    && forall|c: int| 0 <= c < a.pats.len() ==> holds(a.pats[c], r.values[c])
}

pub open spec fn matches_arm(t: Table, r: Row, i: int) -> bool {
    0 <= i < t.arms.len() && fits(t.arms[i], r)
    && (!t.arms[i].guarded || r.guards.contains(i))
}

pub open spec fn first(ids: Seq<int>) -> Option<int> {
    if ids.len() == 0 { None } else { Some(ids[0]) }
}

pub open spec fn source_hits(t: Table, r: Row) -> Seq<int> {
    Seq::new(t.arms.len(), |i: int| i).filter(|i: int| matches_arm(t, r, i))
}

pub open spec fn eval_table_spec(table: Table, row: Row) -> Option<int> {
    first(source_hits(table, row))
}

pub open spec fn target(g: Tree, c: int, edges: Map<int, int>, x: Cell) -> Option<int> {
    if 0 <= c < g.encoders.len() && g.encoders[c].dom().contains(x)
        && edges.dom().contains(g.encoders[c][x]) {
        Some(edges[g.encoders[c][x]])
    } else { None }
}

pub open spec fn walk(g: Tree, id: int, r: Row, fuel: nat) -> Option<Seq<int>>
    decreases fuel,
{
    if fuel == 0 || id < 0 || id >= g.nodes.len() { None }
    else {
        match g.nodes[id] {
            Node::Leaf(a) => if g.collect { None } else {
                Some(match a { Some(i) => seq![i], None => Seq::empty() })
            },
            Node::Guard(i, next) => if g.collect { None }
                else if r.guards.contains(i) { Some(seq![i]) }
                else { walk(g, next, r, (fuel - 1) as nat) },
            Node::Test(c, edges) => if 0 <= c < r.values.len() {
                match target(g, c, edges, r.values[c]) {
                    Some(next) => walk(g, next, r, (fuel - 1) as nat),
                    None => None,
                }
            } else { None },
            Node::Collect(items) => if g.collect {
                Some(items.filter(|p: (int, bool)| !p.1 || r.guards.contains(p.0))
                    .map_values(|p: (int, bool)| p.0))
            } else { None },
        }
    }
}

pub open spec fn eval_tree_spec(tree: Tree, row: Row) -> Option<int> {
    match walk(tree, tree.root, row, tree.nodes.len()) {
        Some(ids) => first(ids),
        None => None,
    }
}

pub open spec fn covers(a: Arm, b: Region) -> bool {
    a.pats.len() == b.len()
    && forall|c: int, x: Cell| 0 <= c < b.len() && b[c].contains(x)
        ==> holds(a.pats[c], x)
}

pub open spec fn apart(p: Pattern, column: Set<Cell>) -> bool {
    forall|x: Cell| #[trigger] column.contains(x) ==> !holds(p, x)
}

pub open spec fn separate(p: Pattern, q: Pattern, column: Set<Cell>) -> bool {
    forall|x: Cell| #[trigger] column.contains(x) ==> !(holds(p, x) && holds(q, x))
}

pub open spec fn excluded(a: Arm, b: Region) -> bool {
    exists|c: int| 0 <= c < b.len() && c < a.pats.len() && #[trigger] apart(a.pats[c], b[c])
}

pub open spec fn candidates(t: Table, b: Region, start: int) -> Seq<int> {
    Seq::new(t.arms.len(), |i: int| i).filter(|i: int| start <= i && !excluded(t.arms[i], b))
}

pub open spec fn branch(g: Tree, b: Region, c: int, edges: Map<int, int>, next: int) -> Region {
    b.update(c, b[c].filter(|x: Cell| target(g, c, edges, x) == Some(next)))
}

pub open spec fn derivation(t: Table, g: Tree, id: int, b: Region, start: int, fuel: nat) -> bool
    decreases fuel,
{
    let live = candidates(t, b, start);
    fuel > 0 && 0 <= id < g.nodes.len() && match g.nodes[id] {
        Node::Leaf(None) => !g.collect && live.len() == 0,
        Node::Leaf(Some(i)) => !g.collect && first(live) == Some(i)
            && !t.arms[i].guarded && covers(t.arms[i], b),
        Node::Guard(i, next) => !g.collect && first(live) == Some(i)
            && t.arms[i].guarded && covers(t.arms[i], b)
            && derivation(t, g, next, b, i + 1, (fuel - 1) as nat),
        Node::Test(c, edges) => 0 <= c < b.len() && forall|x: Cell| b[c].contains(x) ==>
            match target(g, c, edges, x) {
                None => false,
                Some(next) => derivation(t, g, next, branch(g, b, c, edges, next),
                    start, (fuel - 1) as nat),
            },
        Node::Collect(items) => g.collect
            && items == live.map_values(|i: int| (i, t.arms[i].guarded))
            && forall|k: int| 0 <= k < live.len() ==> covers(t.arms[live[k]], b),
    }
}

pub open spec fn compiled(t: Table, g: Tree) -> bool {
    g.collect == (t.policy == Policy::Collect) && g.encoders.len() == t.columns.len()
    && ((exists|c: int| 0 <= c < t.columns.len() && t.columns[c] == Set::empty())
        || derivation(t, g, g.root, t.columns, 0, g.nodes.len()))
}

pub enum Coverage { Complete, Missing, TooLarge }

pub struct Report {
    pub coverage: Coverage,
    pub pairs: Seq<(int, int)>,
}

pub open spec fn coverage_certificate(t: Table, boxes: Set<Region>) -> bool {
    (forall|r: Row| #[trigger] inside(t.columns, r) ==>
        exists|b: Region| #[trigger] boxes.contains(b) && inside(b, r))
    && (forall|b: Region| #[trigger] boxes.contains(b) ==>
        exists|i: int| 0 <= i < t.arms.len() && !t.arms[i].guarded
            && #[trigger] covers(t.arms[i], b))
}

pub open spec fn pair_certificate(t: Table, pairs: Seq<(int, int)>) -> bool {
    forall|i: int, j: int| #![trigger pairs.contains((i, j))]
        0 <= i < j < t.arms.len() && !pairs.contains((i, j)) ==>
        exists|c: int| 0 <= c < t.columns.len() && c < t.arms[i].pats.len()
            && c < t.arms[j].pats.len()
            && #[trigger] separate(t.arms[i].pats[c], t.arms[j].pats[c], t.columns[c])
}

pub open spec fn analyzed(t: Table, report: Report) -> bool {
    (report.coverage == Coverage::Complete ==>
        exists|boxes: Set<Region>| coverage_certificate(t, boxes))
    && (t.policy == Policy::Unique && report.coverage != Coverage::TooLarge
        ==> pair_certificate(t, report.pairs))
}

pub enum Event {
    Expand,
    Intern(Node),
    Finish(int, Seq<Map<Cell, int>>, bool),
    Reject,
}

pub type Events = spec_fn(nat) -> Event;

pub open spec fn run(events: Events, at: nat, expansions: nat, slots: nat, nodes: Seq<Node>)
    -> Result<Tree, ()>
    decreases expansions + slots,
{
    match events(at) {
        Event::Expand => if expansions == 0 { Err(()) } else {
            run(events, at + 1, (expansions - 1) as nat, slots, nodes)
        },
        Event::Intern(n) => if slots == 0 { Err(()) } else {
            run(events, at + 1, expansions, (slots - 1) as nat, nodes.push(n))
        },
        Event::Finish(root, encoders, collect) => if 0 <= root < nodes.len() {
            Ok(Tree { encoders, nodes, root, collect })
        } else { Err(()) },
        Event::Reject => Err(()),
    }
}

pub open spec fn compile_run(events: Events, max_nodes: nat) -> Result<Tree, ()> {
    run(events, 0, max_nodes, max_nodes, Seq::empty())
}

pub open spec fn cell(value: Scalar) -> Cell {
    Cell { depth: 0, value }
}

pub open spec fn plain(pats: Seq<Pattern>) -> Arm {
    Arm { pats, guarded: false }
}

pub open spec fn useful(t: Table, pairs: Seq<(int, int)>) -> bool {
    analyzed(t, Report { coverage: Coverage::Complete, pairs })
    && pair_certificate(t, pairs)
    && (exists|events: Events, tree: Tree|
        #![trigger compile_run(events, 4096), compiled(t, tree)]
        compile_run(events, 4096) == Ok(tree)
        && compiled(t, tree) && 0 < tree.nodes.len() <= 4096)
    && (exists|r: Row| inside(t.columns, r))
}

pub open spec fn routing_table() -> Table {
    let a = cell(Scalar::Variant(seq![97u8]));
    let b = cell(Scalar::Variant(seq![98u8]));
    let c = cell(Scalar::Variant(seq![99u8]));
    let lo = cell(Scalar::Bit(false));
    let hi = cell(Scalar::Bit(true));
    Table {
        policy: Policy::Unique,
        columns: seq![set![a, b, c], set![lo, hi]],
        arms: seq![
            plain(seq![Pattern::Literal(a), Pattern::Literal(lo)]),
            plain(seq![Pattern::Literal(a), Pattern::Literal(hi)]),
            plain(seq![Pattern::Literal(b), Pattern::Wild(0)]),
            plain(seq![Pattern::Literal(c), Pattern::Wild(0)]),
        ],
    }
}

pub open spec fn priority_table() -> Table {
    let hi = cell(Scalar::Bit(true));
    Table {
        policy: Policy::First,
        columns: seq![set![cell(Scalar::Bit(false)), hi]],
        arms: seq![plain(seq![Pattern::Wild(0)]), plain(seq![Pattern::Literal(hi)])],
    }
}

pub open spec fn interval_table() -> Table {
    Table {
        policy: Policy::First,
        columns: seq![vstd::set_lib::set_int_range(-3, 4).map(|v: int| cell(Scalar::Integer(v)))],
        arms: seq![plain(seq![Pattern::Interval(0, -2, 1)]), plain(seq![Pattern::Wild(0)])],
    }
}

pub open spec fn reachable(t: Table, i: int) -> bool {
    exists|r: Row| inside(t.columns, r) && eval_table_spec(t, r) == Some(i)
}

pub proof fn routing_witness()
    ensures
        useful(routing_table(), Seq::empty()),
        forall|i: int| 0 <= i < 4 ==> reachable(routing_table(), i),
{
    admit();
}

pub proof fn priority_witness()
    ensures
        useful(priority_table(), seq![(0int, 1int)]),
        exists|r: Row| inside(priority_table().columns, r)
            && source_hits(priority_table(), r) == seq![0int, 1int]
            && eval_table_spec(priority_table(), r) == Some(0int),
{
    admit();
}

pub proof fn interval_witness()
    ensures
        useful(interval_table(), seq![(0int, 1int)]),
        forall|v: int| #![trigger cell(Scalar::Integer(v))] -3 <= v <= 3 ==> {
            let r = Row { values: seq![cell(Scalar::Integer(v))], guards: Set::empty() };
            inside(interval_table().columns, r)
            && eval_table_spec(interval_table(), r) == Some(if -2 <= v <= 1 { 0int } else { 1int })
        },
{
    admit();
}

pub proof fn preservation(table: Table, tree: Tree, row: Row)
    requires compiled(table, tree), inside(table.columns, row),
    ensures
        eval_tree_spec(tree, row) == eval_table_spec(table, row),
        walk(tree, tree.root, row, tree.nodes.len()) == Some(
            if table.policy == Policy::Collect { source_hits(table, row) }
            else { match eval_table_spec(table, row) { Some(i) => seq![i], None => Seq::empty() } }
        ),
{
    admit();
}

pub proof fn exhaustiveness(table: Table, report: Report, row: Row)
    requires
        analyzed(table, report), report.coverage == Coverage::Complete, inside(table.columns, row),
    ensures
        eval_table_spec(table, row).is_some(),
        forall|g: Tree| compiled(table, g) ==> eval_tree_spec(g, row).is_some(),
{
    admit();
}

pub proof fn determinism(table: Table, row: Row, i: int, j: int)
    requires
        inside(table.columns, row),
        pair_certificate(table, Seq::empty()) || (exists|report: Report|
            analyzed(table, report) && table.policy == Policy::Unique
            && report.coverage != Coverage::TooLarge && report.pairs.len() == 0),
        matches_arm(table, row, i),
        matches_arm(table, row, j),
    ensures i == j, source_hits(table, row).len() == 1,
{
    admit();
}

pub proof fn termination(events: Events, max_nodes: nat)
    ensures
        match compile_run(events, max_nodes) {
            Ok(g) => 0 <= g.root < g.nodes.len() <= max_nodes,
            Err(()) => true,
        },
        forall|other: Events|
            (forall|k: nat| k <= 2 * max_nodes ==> #[trigger] events(k) == other(k))
            ==> compile_run(events, max_nodes) == compile_run(other, max_nodes),
{
    admit();
}

}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
    result.is_some() == (used < limit),
    result matches Some(next) ==> next as int == used as int + 1 && next <= limit,
    forall|events: Events, slots: nat, nodes: Seq<Node>|
        used <= limit && events(0) == Event::Expand ==>
        #[trigger] run(events, 0, (limit - used) as nat, slots, nodes) == match result {
            Some(next) => run(events, 1, (limit - next) as nat, slots, nodes),
            None => Err(()),
        },
))]
pub fn reserve_expansion(used: usize, limit: usize) -> Option<usize> {
    if used >= limit {
        None
    } else {
        used.checked_add(1)
    }
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    requires a.0 <= a.1, b.0 <= b.1,
    ensures
        result == (exists|x: int|
            holds(Pattern::Interval(0, a.0 as int, a.1 as int), cell(Scalar::Integer(x)))
            && holds(Pattern::Interval(0, b.0 as int, b.1 as int), cell(Scalar::Integer(x)))),
))]
pub fn intervals_overlap(a: (u32, u32), b: (u32, u32)) -> bool {
    #[cfg(verus_keep_ghost)]
    proof! {
        if a.0 <= b.1 && b.0 <= a.1 {
            let x = if a.0 >= b.0 { a.0 as int } else { b.0 as int };
            assert(holds(Pattern::Interval(0, a.0 as int, a.1 as int), cell(Scalar::Integer(x))));
            assert(holds(Pattern::Interval(0, b.0 as int, b.1 as int), cell(Scalar::Integer(x))));
        }
    }
    a.0 <= b.1 && b.0 <= a.1
}
