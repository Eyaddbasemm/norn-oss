# norn-linkage

Deterministic entity matching without floats, I/O or a clock. Ring 0: depends on `norn-canonical` for the profile digest, `serde` and `unicode-normalization`. See the [Rust API](src/lib.rs) and [laws](tests/laws.rs).

## Normalizers

Each returns `None` when the text cannot be a value of that kind, and applying one twice changes nothing.

- Tax ID: ASCII letters and digits in upper case, at least five characters. Other letters are refused.
- Email: trimmed ASCII in lower case. `normalize_email_mailbox` also drops a `+tag`.
- Phone: `+` and 8 to 15 digits. `+` and `00` mark an international number and one leading `0` is a trunk prefix. The caller supplies the default country code. A bare number of more than 10 digits that starts with that code is read as international.
- IBAN: 15 to 34 characters with a valid ISO 13616 mod-97 checksum. Country-specific lengths are not checked.
- Name: NFKD in lower case, without Latin accents, Arabic vowel marks or tatweel, with alef, yeh and teh marbuta forms folded and Arabic digits in ASCII.

## Blocking key

`blocking_key` gives Arabic and Latin spellings of a name one consonant key, for example `mhmd` for محمد and Mohamed. It proposes candidates and does not decide a match: unrelated names can share a key. Vowels, articles, common company words, repeated consonants and a final `h` are dropped. `c` stands for the sound sh and `x` for kh. Text in other scripts keeps its letters.

## Scoring

`MatchProfile::admit` checks a profile, orders its rules and computes its SHA-256 digest. Rule order in the file changes neither the digest nor a score.

`score_pair` compares two records. A field that is absent, `None` or not a valid value is `Missing` and scores 0, so a caller who may not see a field must pass `None`. The result names fields, outcomes and weights, never values.

Edit distance runs on at most 128 characters per side. Longer text agrees only when it is equal.
