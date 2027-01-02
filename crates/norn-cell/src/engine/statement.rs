const BYTE_ORDER_MARK: &[u8] = "\u{feff}".as_bytes();

#[derive(Debug)]
struct Tokens<'a> {
    sql: &'a str,
    at: usize,
}

const fn tokens(sql: &str) -> Tokens<'_> {
    Tokens { sql, at: 0 }
}

impl<'a> Iterator for Tokens<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let bytes = self.sql.as_bytes();
        loop {
            let start = self.at;
            let byte = *bytes.get(start)?;
            let next = bytes.get(start.saturating_add(1)).copied();
            let end = match byte {
                b'\'' | b'"' | b'`' => past_quoted(bytes, start.saturating_add(1), byte),
                b'[' => past(bytes, start.saturating_add(1), b']'),
                b'-' if next == Some(b'-') => {
                    self.at = past(bytes, start, b'\n');
                    continue;
                }
                b'/' if next == Some(b'*') => {
                    self.at = past_comment(self.sql, start.saturating_add(2));
                    continue;
                }
                0xef if bytes.get(start..start.saturating_add(3)) == Some(BYTE_ORDER_MARK) => {
                    self.at = start.saturating_add(3);
                    continue;
                }
                _ if byte.is_ascii_whitespace() => {
                    self.at = start.saturating_add(1);
                    continue;
                }
                _ if in_word(byte) => bytes
                    .iter()
                    .skip(start)
                    .position(|byte| !in_word(*byte))
                    .map_or(bytes.len(), |length| start.saturating_add(length)),
                _ => start.saturating_add(1),
            };
            self.at = end;
            return self.sql.get(start..end);
        }
    }
}

const fn in_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || !byte.is_ascii()
}

fn past_quoted(bytes: &[u8], mut at: usize, quote: u8) -> usize {
    while let Some(&byte) = bytes.get(at) {
        at = at.saturating_add(1);
        if byte == quote {
            if bytes.get(at) == Some(&quote) {
                at = at.saturating_add(1);
                continue;
            }
            return at;
        }
    }
    bytes.len()
}

fn past(bytes: &[u8], from: usize, end: u8) -> usize {
    bytes
        .iter()
        .skip(from)
        .position(|byte| *byte == end)
        .map_or(bytes.len(), |length| {
            from.saturating_add(length).saturating_add(1)
        })
}

fn past_comment(sql: &str, from: usize) -> usize {
    sql.get(from..)
        .and_then(|rest| rest.find("*/"))
        .map_or(sql.len(), |length| {
            from.saturating_add(length).saturating_add(2)
        })
}

const READ_ONLY_PRAGMA_TVFS: &[&str] = &[
    "pragma_collation_list",
    "pragma_compile_options",
    "pragma_data_version",
    "pragma_database_list",
    "pragma_foreign_key_list",
    "pragma_freelist_count",
    "pragma_function_list",
    "pragma_index_info",
    "pragma_index_list",
    "pragma_index_xinfo",
    "pragma_module_list",
    "pragma_page_count",
    "pragma_pragma_list",
    "pragma_table_info",
    "pragma_table_list",
    "pragma_table_xinfo",
];

fn is(token: &str, words: &[&str]) -> bool {
    words.iter().any(|word| token.eq_ignore_ascii_case(word))
}

fn unquote(token: &str) -> &str {
    if let Some(inner) = token
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        return inner;
    }
    if let Some(inner) = token
        .strip_prefix('`')
        .and_then(|rest| rest.strip_suffix('`'))
    {
        return inner;
    }
    if let Some(inner) = token
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return inner;
    }
    if let Some(inner) = token
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
    {
        return inner;
    }
    token
}

pub(super) fn is_read_only_pragma_tvf(name: &str) -> bool {
    is(name, READ_ONLY_PRAGMA_TVFS)
}

fn is_mutating_pragma_name(name: &str) -> bool {
    name.get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("pragma_"))
        && !is_read_only_pragma_tvf(name)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Clause {
    Other,
    WithStart,
    WithAfterName,
    WithAfterAs,
    WithAfterBody,
    FromExpectTable,
    FromAfterSchema,
    FromExpectQualifiedTable,
    FromAfterTable,
    FromExpectAlias,
    FromCondition,
}

#[derive(Clone, Copy)]
struct Frame {
    clause: Clause,
    cte_base: usize,
}

fn is_from_terminator(token: &str) -> bool {
    is(
        token,
        &[
            "WHERE",
            "GROUP",
            "HAVING",
            "WINDOW",
            "ORDER",
            "LIMIT",
            "UNION",
            "INTERSECT",
            "EXCEPT",
            "SELECT",
            "VALUES",
            "SET",
            "RETURNING",
        ],
    )
}

struct TableTracker<'a> {
    frames: Vec<Frame>,
    ctes: Vec<&'a str>,
}

impl<'a> TableTracker<'a> {
    fn new() -> Self {
        Self {
            frames: vec![Frame {
                clause: Clause::Other,
                cte_base: 0,
            }],
            ctes: Vec::new(),
        }
    }

    fn push_frame(&mut self, clause: Clause) {
        self.frames.push(Frame {
            clause,
            cte_base: self.ctes.len(),
        });
    }

    fn step_other(&mut self, token: &'a str) {
        if token == "(" {
            self.push_frame(Clause::Other);
        } else if is(token, &["WITH"]) {
            if let Some(frame) = self.frames.last_mut() {
                frame.clause = Clause::WithStart;
            }
        } else if is(token, &["FROM"])
            && let Some(frame) = self.frames.last_mut()
        {
            frame.clause = Clause::FromExpectTable;
        }
    }

    fn step_from_table(&mut self, token: &'a str, peek: Option<&'a str>, qualified: bool) -> bool {
        if token == "(" {
            if let Some(frame) = self.frames.last_mut() {
                frame.clause = Clause::FromAfterTable;
            }
            let inner = if peek.is_some_and(|next| is(next, &["SELECT", "WITH", "VALUES"])) {
                Clause::Other
            } else {
                Clause::FromExpectTable
            };
            self.push_frame(inner);
            return false;
        }
        if !qualified && peek == Some(".") {
            if let Some(frame) = self.frames.last_mut() {
                frame.clause = Clause::FromAfterSchema;
            }
            return false;
        }
        if let Some(frame) = self.frames.last_mut() {
            frame.clause = Clause::FromAfterTable;
        }
        let table = unquote(token);
        let has_args = peek == Some("(");
        let shadowed =
            !qualified && !has_args && self.ctes.iter().any(|cte| cte.eq_ignore_ascii_case(table));
        !shadowed && is_mutating_pragma_name(table)
    }

    fn step_from_after_table(&mut self, token: &'a str) {
        if token == "(" {
            self.push_frame(Clause::Other);
        } else if token == "," || is(token, &["JOIN"]) {
            if let Some(frame) = self.frames.last_mut() {
                frame.clause = Clause::FromExpectTable;
            }
        } else if is(token, &["AS"]) {
            if let Some(frame) = self.frames.last_mut() {
                frame.clause = Clause::FromExpectAlias;
            }
        } else if is(token, &["ON", "USING"]) {
            if let Some(frame) = self.frames.last_mut() {
                frame.clause = Clause::FromCondition;
            }
        } else if is_from_terminator(token)
            && let Some(frame) = self.frames.last_mut()
        {
            frame.clause = Clause::Other;
        }
    }

    fn observe(&mut self, token: &'a str, peek: Option<&'a str>) -> bool {
        if token == ")" {
            if self.frames.len() > 1
                && let Some(popped) = self.frames.pop()
            {
                self.ctes.truncate(popped.cte_base);
            }
            return false;
        }
        let clause = self.frames.last().map_or(Clause::Other, |f| f.clause);
        match clause {
            Clause::Other => {
                self.step_other(token);
                false
            }
            Clause::WithStart => {
                if !is(token, &["RECURSIVE"]) {
                    if !token.starts_with('\'') {
                        self.ctes.push(unquote(token));
                    }
                    if let Some(frame) = self.frames.last_mut() {
                        frame.clause = Clause::WithAfterName;
                    }
                }
                false
            }
            Clause::WithAfterName => {
                if token == "(" {
                    self.push_frame(Clause::Other);
                } else if is(token, &["AS"]) {
                    if let Some(frame) = self.frames.last_mut() {
                        frame.clause = Clause::WithAfterAs;
                    }
                } else if let Some(frame) = self.frames.last_mut() {
                    frame.clause = Clause::Other;
                }
                false
            }
            Clause::WithAfterAs => {
                if token == "(" {
                    if let Some(frame) = self.frames.last_mut() {
                        frame.clause = Clause::WithAfterBody;
                    }
                    self.push_frame(Clause::Other);
                } else if !is(token, &["NOT", "MATERIALIZED"])
                    && let Some(frame) = self.frames.last_mut()
                {
                    frame.clause = Clause::Other;
                }
                false
            }
            Clause::WithAfterBody => {
                if token == "," {
                    if let Some(frame) = self.frames.last_mut() {
                        frame.clause = Clause::WithStart;
                    }
                } else {
                    if let Some(frame) = self.frames.last_mut() {
                        frame.clause = Clause::Other;
                    }
                    self.step_other(token);
                }
                false
            }
            Clause::FromExpectTable => self.step_from_table(token, peek, false),
            Clause::FromAfterSchema => {
                if let Some(frame) = self.frames.last_mut() {
                    frame.clause = if token == "." {
                        Clause::FromExpectQualifiedTable
                    } else {
                        Clause::FromAfterTable
                    };
                }
                false
            }
            Clause::FromExpectQualifiedTable => self.step_from_table(token, peek, true),
            Clause::FromAfterTable => {
                self.step_from_after_table(token);
                false
            }
            Clause::FromExpectAlias => {
                if let Some(frame) = self.frames.last_mut() {
                    frame.clause = Clause::FromAfterTable;
                }
                false
            }
            Clause::FromCondition => {
                if token == "(" {
                    self.push_frame(Clause::Other);
                } else if token == "," || is(token, &["JOIN"]) {
                    if let Some(frame) = self.frames.last_mut() {
                        frame.clause = Clause::FromExpectTable;
                    }
                } else if is_from_terminator(token)
                    && let Some(frame) = self.frames.last_mut()
                {
                    frame.clause = Clause::Other;
                }
                false
            }
        }
    }
}

#[cfg(all(feature = "native", feature = "fault-injection"))]
pub(super) fn uses_mutating_pragma_tvf(sql: &str) -> bool {
    let mut tracker = TableTracker::new();
    let mut rest = tokens(sql).peekable();
    while let Some(token) = rest.next() {
        if token == ";" {
            break;
        }
        if tracker.observe(token, rest.peek().copied()) {
            return true;
        }
    }
    false
}

fn is_named_parameter(token: &str) -> bool {
    token.starts_with(['$', '@', '#', ':'])
}

fn is_load_extension_call(token: &str, peek: Option<&str>) -> bool {
    !token.starts_with('\'') && is(unquote(token), &["load_extension"]) && peek == Some("(")
}

pub(super) fn may_read(sql: &str) -> bool {
    tokens(sql)
        .next()
        .is_some_and(|first| is(first, &["SELECT", "WITH", "VALUES"]))
}

pub(super) fn only_reads(sql: &str) -> bool {
    if !may_read(sql) {
        return false;
    }
    let mut tracker = TableTracker::new();
    let mut rest = tokens(sql).peekable();
    while let Some(token) = rest.next() {
        if token == ";" {
            return rest.next().is_none();
        }
        let peek = rest.peek().copied();
        if is_named_parameter(token)
            || is(token, &["INSERT", "UPDATE", "DELETE"])
            || is(token, &["REPLACE"]) && peek != Some("(")
            || is_load_extension_call(token, peek)
            || tracker.observe(token, peek)
        {
            return false;
        }
    }
    true
}

#[must_use]
pub fn controls_transaction(sql: &str) -> bool {
    let mut begins = true;
    tokens(sql).any(|token| {
        let first = std::mem::replace(&mut begins, token == ";");
        is_named_parameter(token)
            || is(token, &["ROLLBACK"])
            || first && is(token, &["BEGIN", "COMMIT", "END", "SAVEPOINT", "RELEASE"])
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::only_reads;

    #[test]
    fn only_reads_rejects_mutating_pragma_tvfs_and_allows_benign_reads() {
        let blocked = [
            "SELECT * FROM pragma_optimize",
            "SELECT * FROM pragma_optimize(0x10002)",
            "SELECT * FROM PRAGMA_OPTIMIZE(0x10002)",
            "SELECT * FROM main.pragma_optimize(0x10002)",
            "SELECT * FROM \"pragma_optimize\"(0x10002)",
            "SELECT * FROM `pragma_optimize`(0x10002)",
            "SELECT * FROM [pragma_optimize](0x10002)",
            "SELECT * FROM 'pragma_optimize'(0x10002)",
            "SELECT * FROM 'pragma_optimize'",
            "SELECT * FROM /*c*/pragma_optimize(0x10002)",
            "WITH t AS (SELECT * FROM pragma_optimize) SELECT * FROM t",
            "WITH pragma_optimize AS (SELECT 1) SELECT * FROM main.pragma_optimize(0x10002)",
            "WITH pragma_optimize AS (SELECT 1) SELECT * FROM pragma_optimize(0x10002)",
            "SELECT * FROM (WITH pragma_optimize AS (SELECT 1) SELECT * FROM pragma_optimize), pragma_optimize",
            "SELECT * FROM item a JOIN item b ON a.id = b.id, pragma_optimize(0x10002)",
            "SELECT * FROM (item, pragma_optimize(0x10002))",
            "SELECT * FROM ((pragma_optimize(0x10002)))",
            "VALUES ((SELECT count(*) FROM pragma_optimize(0x10002)))",
            "SELECT * FROM pragma_wal_checkpoint",
            "SELECT * FROM pragma_incremental_vacuum",
            "SELECT * FROM pragma_journal_mode",
            "SELECT * FROM pragma_page_size",
            "SELECT load_extension('mod')",
            "SELECT \"load_extension\"('mod')",
        ];
        norn_testkit::finite::check_property(blocked, |sql| {
            assert!(!only_reads(sql), "expected write classification: {sql}");
        });

        let allowed = [
            "SELECT 'pragma_optimize'",
            "SELECT id FROM item WHERE note = 'pragma_optimize'",
            "SELECT 'pragma_wal_checkpoint'",
            "SELECT 'pragma_custom_value'",
            "SELECT \"pragma_mode\" FROM config",
            "SELECT id AS pragma_flag FROM item",
            "SELECT id FROM item AS pragma_alias",
            "SELECT id FROM item pragma_alias",
            "WITH pragma_rows AS (SELECT id FROM item) SELECT * FROM pragma_rows",
            "WITH RECURSIVE pragma_rows(n) AS (VALUES (1) UNION ALL SELECT n + 1 FROM pragma_rows WHERE n < 3) SELECT n FROM pragma_rows",
            "SELECT 'it''pragma_optimize'",
            "SELECT 'load_extension'",
            "SELECT name FROM pragma_table_info('item', 'main')",
            "SELECT name FROM pragma_table_xinfo('item', 'main')",
            "SELECT name FROM pragma_table_list",
            "SELECT id FROM pragma_foreign_key_list('item', 'main')",
            "SELECT name FROM pragma_index_list('item', 'main')",
            "SELECT name FROM pragma_index_info('idx', 'main')",
            "SELECT name FROM pragma_index_xinfo('idx', 'main')",
            "SELECT name FROM pragma_database_list",
            "SELECT name FROM pragma_collation_list",
            "SELECT * FROM pragma_compile_options",
            "SELECT * FROM pragma_function_list",
            "SELECT * FROM pragma_module_list",
            "SELECT * FROM pragma_pragma_list",
            "SELECT * FROM pragma_data_version",
            "SELECT * FROM pragma_page_count",
            "SELECT * FROM pragma_freelist_count",
            "SELECT id FROM item",
        ];
        norn_testkit::finite::check_property(allowed, |sql| {
            assert!(only_reads(sql), "expected read classification: {sql}");
        });
    }
}
