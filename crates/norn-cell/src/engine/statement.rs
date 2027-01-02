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
                b'\'' | b'"' | b'`' => past(bytes, start.saturating_add(1), byte),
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

fn is_mutating_pragma_tvf_token(token: &str) -> bool {
    let name = unquote(token);
    name.get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("pragma_"))
        && !is_read_only_pragma_tvf(name)
}

#[cfg(feature = "native")]
pub(super) fn uses_mutating_pragma_tvf(sql: &str) -> bool {
    tokens(sql).any(is_mutating_pragma_tvf_token)
}

fn is_named_parameter(token: &str) -> bool {
    token.starts_with(['$', '@', '#', ':'])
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
    let mut rest = tokens(sql).peekable();
    while let Some(token) = rest.next() {
        if token == ";" {
            return rest.next().is_none();
        }
        if is_named_parameter(token)
            || is_mutating_pragma_tvf_token(token)
            || is(token, &["INSERT", "UPDATE", "DELETE"])
            || is(token, &["REPLACE"]) && rest.peek() != Some(&"(")
            || is(unquote(token), &["load_extension"]) && rest.peek() == Some(&"(")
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
    fn only_reads_rejects_mutating_pragma_tvfs_and_allows_introspection() {
        let blocked = [
            "SELECT * FROM pragma_optimize(0x10002)",
            "SELECT * FROM PRAGMA_OPTIMIZE(0x10002)",
            "SELECT * FROM main.pragma_optimize(0x10002)",
            "SELECT * FROM \"pragma_optimize\"(0x10002)",
            "SELECT * FROM `pragma_optimize`(0x10002)",
            "SELECT * FROM [pragma_optimize](0x10002)",
            "SELECT * FROM 'pragma_optimize'(0x10002)",
            "SELECT * FROM 'pragma_optimize'",
            "WITH x AS (SELECT * FROM pragma_optimize(0x10002)) SELECT * FROM x",
            "VALUES ((SELECT count(*) FROM pragma_optimize(0x10002)))",
            "SELECT * FROM pragma_wal_checkpoint",
            "SELECT * FROM pragma_incremental_vacuum",
            "SELECT * FROM pragma_journal_mode",
            "SELECT * FROM pragma_page_size",
            "SELECT load_extension('mod')",
        ];
        norn_testkit::finite::check_property(blocked, |sql| {
            assert!(!only_reads(sql), "expected write classification: {sql}");
        });

        let allowed = [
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
