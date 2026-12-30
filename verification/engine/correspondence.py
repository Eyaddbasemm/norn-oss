"""Cross-layer Verus<->Spock structural and AST-BFS correspondence checker.

Note on assurance boundaries:
- Verus SMT discharges full Rust/ghost arithmetic, bitvector, and specification soundness.
- This module verifies cross-layer structural correspondence between shipped Rust Verus
  cores and paired Spock protocol specs, and executes an AST-level Spock-subset BFS
  interpreter across all four paired Spock specs to verify state-space invariants,
  step properties, reachability witnesses, refusal polarity probes, action firing, and
  single-fault mutant isolation.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import sys
from typing import Any, NamedTuple


ROOT = Path(__file__).resolve().parents[2]


class Token(NamedTuple):
    kind: str
    text: str
    line: int


@dataclass(frozen=True)
class RustFunction:
    name: str
    is_pub: bool
    return_type: str
    has_verus_spec: bool
    verus_spec_text: str
    body_text: str
    enum_variants_used: dict[str, frozenset[str]]
    calls: tuple[str, ...]
    qualified_calls: tuple[str, ...]
    match_arm_count: int


@dataclass(frozen=True)
class ParsedRustCore:
    path: str
    enums: dict[str, tuple[str, ...]]
    structs: dict[str, tuple[str, ...]]
    exec_functions: dict[str, RustFunction]
    proof_functions: frozenset[str]
    spec_functions: dict[str, str]
    sibling_cores: frozenset[str]
    unconditional_path_mods: frozenset[str]


@dataclass(frozen=True)
class IntLit:
    value: int


@dataclass(frozen=True)
class BoolLit:
    value: bool


@dataclass(frozen=True)
class IdentExpr:
    name: str


@dataclass(frozen=True)
class FieldAccessExpr:
    obj: Any
    field: str


@dataclass(frozen=True)
class IndexExpr:
    obj: Any
    index: Any


@dataclass(frozen=True)
class ListLitExpr:
    elements: tuple[Any, ...]


@dataclass(frozen=True)
class SetLitExpr:
    elements: tuple[Any, ...]


@dataclass(frozen=True)
class UnaryOpExpr:
    op: str
    operand: Any


@dataclass(frozen=True)
class BinOpExpr:
    op: str
    left: Any
    right: Any


@dataclass(frozen=True)
class LetExpr:
    name: str
    value: Any
    body: Any


@dataclass(frozen=True)
class RequireExpr:
    cond: Any
    body: Any


@dataclass(frozen=True)
class RequireLetSomeExpr:
    var: str
    value: Any
    body: Any


@dataclass(frozen=True)
class IfExpr:
    cond: Any
    then_branch: Any
    else_branch: Any


@dataclass(frozen=True)
class AnyBlockExpr:
    branches: tuple[Any, ...]


@dataclass(frozen=True)
class RangeDomain:
    start: int
    end: int
    inclusive: bool


@dataclass(frozen=True)
class TypeDomain:
    type_name: str


@dataclass(frozen=True)
class SetDomain:
    elements: tuple[Any, ...]


@dataclass(frozen=True)
class AnyBindExpr:
    var: str
    domain: Any
    body: Any


@dataclass(frozen=True)
class AllQuantExpr:
    var: str
    domain: Any
    body: Any


@dataclass(frozen=True)
class StructLitExpr:
    type_name: str
    base: Any | None
    fields: tuple[tuple[str, Any], ...]


@dataclass(frozen=True)
class CallExpr:
    callee: str
    args: tuple[Any, ...]


@dataclass(frozen=True)
class MethodCallExpr:
    receiver: Any
    method: str
    args: tuple[Any, ...]


@dataclass(frozen=True)
class LambdaExpr:
    params: tuple[str, ...]
    body: Any


@dataclass(frozen=True)
class SpockFnDecl:
    name: str
    params: tuple[str, ...]
    body: Any
    body_text: str
    is_action: bool
    require_exprs: tuple[Any, ...]
    has_conditional: bool
    outcomes_produced: frozenset[str]
    uses_possibly: bool
    uses_eventually: bool


@dataclass(frozen=True)
class SpockModel:
    name: str
    parent: str | None
    const_overrides: dict[str, Any]
    init_action: str | None
    next_action: str | None
    constraints: tuple[str, ...]
    invariants: tuple[str, ...]
    step_properties: tuple[str, ...]
    properties: tuple[str, ...]
    expect_kind: str | None
    expect_target: str | None


@dataclass(frozen=True)
class ParsedSpockSpec:
    path: str
    consts: dict[str, str]
    range_types: dict[str, RangeDomain]
    sum_types: dict[str, tuple[str, ...]]
    structs: dict[str, tuple[str, ...]]
    helper_fns: dict[str, SpockFnDecl]
    actions: dict[str, SpockFnDecl]
    predicates: dict[str, SpockFnDecl]
    models: dict[str, SpockModel]


@dataclass(frozen=True)
class BfsSummary:
    model: str
    states: int
    transitions: int
    truncated: bool
    violations: dict[str, int]
    witnesses: dict[str, bool]
    action_fires: dict[str, int]
    outcomes_seen: frozenset[str]


@dataclass(frozen=True)
class CorrespondenceReport:
    checked_pairs: tuple[str, ...]
    bfs_summaries: dict[str, BfsSummary]
    errors: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.errors


def _tokenize_rust(source: str) -> list[Token]:
    tokens: list[Token] = []
    i = 0
    n = len(source)
    line = 1
    two_char = {"=>", "::", "..", "==", "!=", "<=", ">=", "&&", "||", "->"}

    while i < n:
        ch = source[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            depth = 1
            while i < n and depth > 0:
                if source[i] == "\n":
                    line += 1
                    i += 1
                elif source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        if ch == "r" and i + 1 < n and source[i + 1] in ('"', "#"):
            j = i + 1
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                start = i
                start_line = line
                j += 1
                closing = '"' + ("#" * hashes)
                end_idx = source.find(closing, j)
                if end_idx == -1:
                    raw = source[start:]
                    line += raw.count("\n")
                    tokens.append(Token("STR", raw, start_line))
                    break
                end = end_idx + len(closing)
                raw = source[start:end]
                line += raw.count("\n")
                tokens.append(Token("STR", raw, start_line))
                i = end
                continue
        if ch == '"':
            start = i
            start_line = line
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    if source[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if source[i] == "\n":
                    line += 1
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            tokens.append(Token("STR", source[start:i], start_line))
            continue
        if ch == "'" and i + 1 < n:
            if i + 2 < n and source[i + 1] != "\\" and source[i + 2] == "'":
                tokens.append(Token("CHAR", source[i : i + 3], line))
                i += 3
                continue
            if source[i + 1] == "\\":
                j = i + 2
                while j < n and source[j] != "'":
                    j += 1
                tokens.append(Token("CHAR", source[i : min(j + 1, n)], line))
                i = min(j + 1, n)
                continue
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(Token("LIFETIME", source[i:j], line))
            i = j
            continue
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            tokens.append(Token("IDENT", source[start:i], line))
            continue
        if ch.isdigit():
            start = i
            i += 1
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            tokens.append(Token("NUM", source[start:i], line))
            continue
        if i + 1 < n and source[i : i + 2] in two_char:
            tokens.append(Token("SYM", source[i : i + 2], line))
            i += 2
            continue
        tokens.append(Token("SYM", ch, line))
        i += 1
    return tokens


def _match_delim(tokens: list[Token], open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for idx in range(open_idx, len(tokens)):
        if tokens[idx].text == open_ch:
            depth += 1
        elif tokens[idx].text == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    raise ValueError(f"unmatched delimiter {open_ch} at line {tokens[open_idx].line}")


def _skip_rust_generics(tokens: list[Token], idx: int) -> int:
    if idx >= len(tokens) or tokens[idx].text != "<":
        return idx
    depth = 0
    while idx < len(tokens):
        if tokens[idx].text == "<":
            depth += 1
        elif tokens[idx].text == ">":
            depth -= 1
            if depth == 0:
                return idx + 1
        idx += 1
    return idx


def _tokens_text(tokens: list[Token]) -> str:
    return " ".join(t.text for t in tokens)


def _parse_rust_enum_variants(tokens: list[Token], open_brace: int, close_brace: int) -> tuple[str, ...]:
    variants: list[str] = []
    idx = open_brace + 1
    while idx < close_brace:
        tok = tokens[idx]
        if tok.text == "#" and idx + 1 < close_brace and tokens[idx + 1].text == "[":
            idx = _match_delim(tokens, idx + 1, "[", "]") + 1
            continue
        if tok.kind == "IDENT":
            variants.append(tok.text)
            idx += 1
            while idx < close_brace and tokens[idx].text != ",":
                if tokens[idx].text == "{":
                    idx = _match_delim(tokens, idx, "{", "}") + 1
                elif tokens[idx].text == "(":
                    idx = _match_delim(tokens, idx, "(", ")") + 1
                else:
                    idx += 1
            if idx < close_brace and tokens[idx].text == ",":
                idx += 1
            continue
        idx += 1
    return tuple(variants)


def _parse_rust_struct_fields(tokens: list[Token], open_brace: int, close_brace: int) -> tuple[str, ...]:
    fields: list[str] = []
    idx = open_brace + 1
    while idx < close_brace:
        tok = tokens[idx]
        if tok.text == "#" and idx + 1 < close_brace and tokens[idx + 1].text == "[":
            idx = _match_delim(tokens, idx + 1, "[", "]") + 1
            continue
        if tok.text == "pub":
            idx += 1
            if idx < close_brace and tokens[idx].text == "(":
                idx = _match_delim(tokens, idx, "(", ")") + 1
            continue
        if tok.kind == "IDENT" and idx + 1 < close_brace and tokens[idx + 1].text == ":":
            fields.append(tok.text)
            idx += 2
            while idx < close_brace and tokens[idx].text != ",":
                if tokens[idx].text == "(":
                    idx = _match_delim(tokens, idx, "(", ")") + 1
                elif tokens[idx].text == "[":
                    idx = _match_delim(tokens, idx, "[", "]") + 1
                elif tokens[idx].text == "<":
                    idx = _skip_rust_generics(tokens, idx)
                else:
                    idx += 1
            if idx < close_brace and tokens[idx].text == ",":
                idx += 1
            continue
        idx += 1
    return tuple(fields)


def _scan_rust_fn_body(
    tokens: list[Token], open_brace: int, close_brace: int
) -> tuple[dict[str, frozenset[str]], tuple[str, ...], tuple[str, ...], int]:
    variants_used: dict[str, set[str]] = {}
    calls: list[str] = []
    qualified_calls: list[str] = []
    match_arms = 0
    idx = open_brace + 1
    while idx < close_brace:
        tok = tokens[idx]
        if tok.text == "=>":
            match_arms += 1
        if (
            tok.kind == "IDENT"
            and idx + 2 < close_brace
            and tokens[idx + 1].text == "::"
            and tokens[idx + 2].kind == "IDENT"
        ):
            left = tok.text
            right = tokens[idx + 2].text
            if left[0].isupper() and right[0].isupper():
                variants_used.setdefault(left, set()).add(right)
            if left[0].islower() and idx + 3 < close_brace:
                after = tokens[idx + 3].text
                if after == "(" or (
                    after == "::" and idx + 4 < close_brace and tokens[idx + 4].text == "<"
                ):
                    qualified_calls.append(f"{left}::{right}")
        if tok.kind == "IDENT" and idx + 1 < close_brace:
            nxt = tokens[idx + 1].text
            if nxt == "(" or (nxt == "::" and idx + 2 < close_brace and tokens[idx + 2].text == "<"):
                if tok.text not in {"if", "while", "match", "for", "return", "Some", "Ok", "Err"}:
                    calls.append(tok.text)
        idx += 1
    frozen_variants = {k: frozenset(v) for k, v in variants_used.items()}
    return frozen_variants, tuple(calls), tuple(qualified_calls), match_arms


def _parse_verus_block(
    tokens: list[Token], open_brace: int, close_brace: int
) -> tuple[set[str], dict[str, str]]:
    proofs: set[str] = set()
    specs: dict[str, str] = {}
    idx = open_brace + 1
    while idx < close_brace:
        if (
            tokens[idx].kind == "IDENT"
            and tokens[idx].text == "proof"
            and idx + 2 < close_brace
            and tokens[idx + 1].text == "fn"
            and tokens[idx + 2].kind == "IDENT"
        ):
            proofs.add(tokens[idx + 2].text)
            idx += 3
            continue
        if (
            tokens[idx].kind == "IDENT"
            and tokens[idx].text == "spec"
            and idx + 2 < close_brace
            and tokens[idx + 1].text == "fn"
            and tokens[idx + 2].kind == "IDENT"
        ):
            spec_name = tokens[idx + 2].text
            j = idx + 3
            while j < close_brace and tokens[j].text != "{":
                j += 1
            if j < close_brace and tokens[j].text == "{":
                close_s = _match_delim(tokens, j, "{", "}")
                specs[spec_name] = _tokens_text(tokens[j + 1 : close_s])
                idx = close_s + 1
                continue
            idx += 3
            continue
        idx += 1
    return proofs, specs


def _extract_verus_spec_attr(attrs: list[list[Token]]) -> tuple[bool, str]:
    for attr in attrs:
        has_cfg = any(t.text == "verus_keep_ghost" for t in attr)
        has_spec = any(t.text == "verus_spec" for t in attr)
        if has_cfg and has_spec:
            return True, _tokens_text(attr)
    return False, ""


def _extract_use_leaf_mods(use_toks: list[Token]) -> set[str]:
    mods: set[str] = set()
    if len(use_toks) < 3 or use_toks[0].text != "crate" or use_toks[1].text != "::":
        return mods
    if any(t.text == "{" for t in use_toks):
        open_b = next(i for i, t in enumerate(use_toks) if t.text == "{")
        close_b = _match_delim(use_toks, open_b, "{", "}")
        for t in use_toks[open_b + 1 : close_b]:
            if t.kind == "IDENT":
                mods.add(t.text)
    else:
        leaf = use_toks[-1]
        if leaf.kind == "IDENT" and leaf.text not in {"vstd", "core", "std"}:
            mods.add(leaf.text)
    return mods


def parse_rust_verus_core(source: str, path: str = "<memory>") -> ParsedRustCore:
    tokens = _tokenize_rust(source)
    enums: dict[str, tuple[str, ...]] = {}
    structs: dict[str, tuple[str, ...]] = {}
    exec_functions: dict[str, RustFunction] = {}
    proof_functions: set[str] = set()
    spec_functions: dict[str, str] = {}
    sibling_cores: set[str] = set()
    unconditional_path_mods: set[str] = set()

    def scan_items(start: int, end: int, owner_prefix: str = "") -> None:
        local_attrs: list[list[Token]] = []
        is_pub_item = False
        pos = start
        while pos < end:
            tok = tokens[pos]
            if tok.text == "#":
                if pos + 2 < end and tokens[pos + 1].text == "!" and tokens[pos + 2].text == "[":
                    pos = _match_delim(tokens, pos + 2, "[", "]") + 1
                    continue
                if pos + 1 < end and tokens[pos + 1].text == "[":
                    close_attr = _match_delim(tokens, pos + 1, "[", "]")
                    local_attrs.append(tokens[pos + 2 : close_attr])
                    pos = close_attr + 1
                    continue
            if (
                tok.text == "verus"
                and pos + 2 < end
                and tokens[pos + 1].text == "!"
                and tokens[pos + 2].text == "{"
            ):
                close_v = _match_delim(tokens, pos + 2, "{", "}")
                p_fns, s_fns = _parse_verus_block(tokens, pos + 2, close_v)
                proof_functions.update(p_fns)
                spec_functions.update(s_fns)
                local_attrs.clear()
                is_pub_item = False
                pos = close_v + 1
                continue
            if tok.text == "use":
                semi = pos + 1
                while semi < end and tokens[semi].text != ";":
                    semi += 1
                sibling_cores.update(_extract_use_leaf_mods(tokens[pos + 1 : semi]))
                local_attrs.clear()
                is_pub_item = False
                pos = semi + 1
                continue
            if tok.text == "mod" and pos + 1 < end and tokens[pos + 1].kind == "IDENT":
                mod_name = tokens[pos + 1].text
                has_path = any(
                    len(attr) >= 3 and attr[0].text == "path" and attr[1].text == "="
                    for attr in local_attrs
                )
                has_verus_cfg = any(
                    attr and attr[0].text == "cfg" and any(t.text == "verus_keep_ghost" for t in attr)
                    for attr in local_attrs
                )
                if has_path:
                    sibling_cores.add(mod_name)
                    if not has_verus_cfg:
                        unconditional_path_mods.add(mod_name)
                local_attrs.clear()
                is_pub_item = False
                pos += 2
                if pos < end and tokens[pos].text == ";":
                    pos += 1
                elif pos < end and tokens[pos].text == "{":
                    pos = _match_delim(tokens, pos, "{", "}") + 1
                continue
            if tok.text == "pub":
                pos += 1
                if pos < end and tokens[pos].text == "(":
                    pos = _match_delim(tokens, pos, "(", ")") + 1
                    is_pub_item = False
                else:
                    is_pub_item = True
                continue
            if tok.text in {"const", "async", "unsafe"}:
                pos += 1
                continue
            if tok.text == "enum" and pos + 1 < end and tokens[pos + 1].kind == "IDENT":
                enum_name = tokens[pos + 1].text
                pos = _skip_rust_generics(tokens, pos + 2)
                while pos < end and tokens[pos].text != "{":
                    pos += 1
                if pos < end and tokens[pos].text == "{":
                    close_e = _match_delim(tokens, pos, "{", "}")
                    enums[enum_name] = _parse_rust_enum_variants(tokens, pos, close_e)
                    pos = close_e + 1
                local_attrs.clear()
                is_pub_item = False
                continue
            if tok.text == "struct" and pos + 1 < end and tokens[pos + 1].kind == "IDENT":
                struct_name = tokens[pos + 1].text
                pos = _skip_rust_generics(tokens, pos + 2)
                while pos < end and tokens[pos].text not in {"{", ";"}:
                    if tokens[pos].text == "(":
                        pos = _match_delim(tokens, pos, "(", ")") + 1
                    else:
                        pos += 1
                if pos < end and tokens[pos].text == "{":
                    close_s = _match_delim(tokens, pos, "{", "}")
                    structs[struct_name] = _parse_rust_struct_fields(tokens, pos, close_s)
                    pos = close_s + 1
                elif pos < end and tokens[pos].text == ";":
                    pos += 1
                local_attrs.clear()
                is_pub_item = False
                continue
            if tok.text == "impl":
                pos += 1
                impl_type = ""
                pos = _skip_rust_generics(tokens, pos)
                if pos < end and tokens[pos].kind == "IDENT":
                    impl_type = tokens[pos].text
                while pos < end and tokens[pos].text != "{":
                    pos += 1
                if pos < end and tokens[pos].text == "{":
                    close_i = _match_delim(tokens, pos, "{", "}")
                    local_attrs.clear()
                    is_pub_item = False
                    scan_items(pos + 1, close_i, f"{impl_type}::" if impl_type else "")
                    pos = close_i + 1
                continue
            if tok.text == "fn" and pos + 1 < end and tokens[pos + 1].kind == "IDENT":
                fn_name = f"{owner_prefix}{tokens[pos + 1].text}"
                has_verus_spec, spec_text = _extract_verus_spec_attr(local_attrs)
                pos = _skip_rust_generics(tokens, pos + 2)
                if pos < end and tokens[pos].text == "(":
                    pos = _match_delim(tokens, pos, "(", ")") + 1
                ret_start = pos
                while pos < end and tokens[pos].text not in {"{", ";"}:
                    pos += 1
                ret_type = _tokens_text(tokens[ret_start:pos])
                if pos < end and tokens[pos].text == "{":
                    close_f = _match_delim(tokens, pos, "{", "}")
                    used, calls, q_calls, arms = _scan_rust_fn_body(tokens, pos, close_f)
                    exec_functions[fn_name] = RustFunction(
                        name=fn_name,
                        is_pub=is_pub_item,
                        return_type=ret_type,
                        has_verus_spec=has_verus_spec,
                        verus_spec_text=spec_text,
                        body_text=_tokens_text(tokens[pos + 1 : close_f]),
                        enum_variants_used=used,
                        calls=calls,
                        qualified_calls=q_calls,
                        match_arm_count=arms,
                    )
                    pos = close_f + 1
                elif pos < end and tokens[pos].text == ";":
                    pos += 1
                local_attrs.clear()
                is_pub_item = False
                continue
            if tok.text == "type":
                while pos < end and tokens[pos].text != ";":
                    pos += 1
                pos += 1
                local_attrs.clear()
                is_pub_item = False
                continue
            pos += 1

    scan_items(0, len(tokens))
    return ParsedRustCore(
        path=path,
        enums=enums,
        structs=structs,
        exec_functions=exec_functions,
        proof_functions=frozenset(proof_functions),
        spec_functions=spec_functions,
        sibling_cores=frozenset(sibling_cores),
        unconditional_path_mods=frozenset(unconditional_path_mods),
    )


def _reachable_variants(parsed: ParsedRustCore, entry_fn: str, enum_name: str) -> frozenset[str]:
    visited: set[str] = set()
    queue = deque([entry_fn])
    found: set[str] = set()
    while queue:
        fn_name = queue.popleft()
        if fn_name in visited:
            continue
        visited.add(fn_name)
        fn = parsed.exec_functions.get(fn_name)
        if fn is None:
            continue
        found.update(fn.enum_variants_used.get(enum_name, frozenset()))
        for callee in fn.calls:
            if callee in parsed.exec_functions and callee not in visited:
                queue.append(callee)
    return frozenset(found)


def _tokenize_spock(source: str) -> list[Token]:
    tokens: list[Token] = []
    i = 0
    n = len(source)
    line = 1
    three_char = {"==>", "..="}
    two_char = {"::", "..", "==", "!=", "<=", ">=", "&&", "||", "->"}

    while i < n:
        ch = source[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    line += 1
                i += 1
            i += 2
            continue
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            tokens.append(Token("IDENT", source[start:i], line))
            continue
        if ch.isdigit():
            start = i
            i += 1
            while i < n and source[i].isdigit():
                i += 1
            tokens.append(Token("NUM", source[start:i], line))
            continue
        if i + 2 < n and source[i : i + 3] in three_char:
            tokens.append(Token("SYM", source[i : i + 3], line))
            i += 3
            continue
        if i + 1 < n and source[i : i + 2] in two_char:
            tokens.append(Token("SYM", source[i : i + 2], line))
            i += 2
            continue
        tokens.append(Token("SYM", ch, line))
        i += 1
    return tokens


class _SpockExprParser:
    def __init__(
        self,
        tokens: list[Token],
        pos: int,
        end: int,
        struct_names: frozenset[str],
    ) -> None:
        self.tokens = tokens
        self.pos = pos
        self.end = end
        self.struct_names = struct_names

    def peek(self, offset: int = 0) -> Token | None:
        idx = self.pos + offset
        return self.tokens[idx] if idx < self.end else None

    def advance(self) -> Token:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def expect(self, text: str) -> Token:
        tok = self.peek()
        if tok is None or tok.text != text:
            got = tok.text if tok else "EOF"
            line = tok.line if tok else -1
            raise ValueError(f"expected `{text}` at line {line}, got `{got}`")
        return self.advance()

    def parse_block_expr(self) -> Any:
        self.expect("{")
        expr = self.parse_stmt_seq()
        self.expect("}")
        return expr

    def parse_stmt_seq(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise ValueError("unexpected EOF in block")
        if tok.text == "let":
            self.advance()
            name = self.advance().text
            if self.peek() and self.peek().text == ":":
                self.advance()
                self._skip_type()
            self.expect("=")
            val = self.parse_expr()
            self.expect(";")
            body = self.parse_stmt_seq()
            return LetExpr(name, val, body)
        if tok.text == "require":
            self.advance()
            if self.peek() and self.peek().text == "let":
                self.advance()
                self.expect("Some")
                self.expect("(")
                var_name = self.advance().text
                self.expect(")")
                self.expect("=")
                val_expr = self.parse_expr()
                self.expect(";")
                body = self.parse_stmt_seq()
                return RequireLetSomeExpr(var_name, val_expr, body)
            cond = self.parse_expr()
            self.expect(";")
            body = self.parse_stmt_seq()
            return RequireExpr(cond, body)
        expr = self.parse_expr()
        if self.peek() and self.peek().text == ";":
            self.advance()
        return expr

    def _skip_type(self) -> None:
        if self.peek() and self.peek().kind == "IDENT":
            self.advance()
            if self.peek() and self.peek().text == "<":
                depth = 0
                while self.pos < self.end:
                    t = self.advance().text
                    if t == "<":
                        depth += 1
                    elif t == ">":
                        depth -= 1
                        if depth == 0:
                            break

    def parse_expr(self) -> Any:
        return self.parse_implies()

    def parse_implies(self) -> Any:
        left = self.parse_or()
        if self.peek() and self.peek().text == "==>":
            self.advance()
            right = self.parse_implies()
            return BinOpExpr("==>", left, right)
        return left

    def parse_or(self) -> Any:
        left = self.parse_and()
        while self.peek() and self.peek().text == "||":
            self.advance()
            right = self.parse_and()
            left = BinOpExpr("||", left, right)
        return left

    def parse_and(self) -> Any:
        left = self.parse_cmp()
        while self.peek() and self.peek().text == "&&":
            self.advance()
            right = self.parse_cmp()
            left = BinOpExpr("&&", left, right)
        return left

    def parse_cmp(self) -> Any:
        left = self.parse_add()
        while self.peek() and self.peek().text in {"==", "!=", "<", "<=", ">", ">=", "in"}:
            op = self.advance().text
            right = self.parse_add()
            left = BinOpExpr(op, left, right)
        return left

    def parse_add(self) -> Any:
        left = self.parse_mul()
        while self.peek() and self.peek().text in {"+", "-"}:
            op = self.advance().text
            right = self.parse_mul()
            left = BinOpExpr(op, left, right)
        return left

    def parse_mul(self) -> Any:
        left = self.parse_unary()
        while self.peek() and self.peek().text in {"*", "/"}:
            op = self.advance().text
            right = self.parse_unary()
            left = BinOpExpr(op, left, right)
        return left

    def parse_unary(self) -> Any:
        tok = self.peek()
        if tok and tok.text in {"!", "-"}:
            op = self.advance().text
            return UnaryOpExpr(op, self.parse_unary())
        return self.parse_postfix()

    def parse_postfix(self) -> Any:
        expr = self.parse_primary()
        while self.peek():
            tok = self.peek()
            if tok.text == ".":
                self.advance()
                member = self.advance().text
                if self.peek() and self.peek().text == "(":
                    args = self._parse_arg_list()
                    expr = MethodCallExpr(expr, member, args)
                else:
                    expr = FieldAccessExpr(expr, member)
                continue
            if tok.text == "[":
                self.advance()
                idx_expr = self.parse_expr()
                self.expect("]")
                expr = IndexExpr(expr, idx_expr)
                continue
            break
        return expr

    def _parse_arg_list(self) -> tuple[Any, ...]:
        self.expect("(")
        args: list[Any] = []
        while self.peek() and self.peek().text != ")":
            args.append(self.parse_expr())
            if self.peek() and self.peek().text == ",":
                self.advance()
            else:
                break
        self.expect(")")
        return tuple(args)

    def _parse_range_or_type_domain(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise ValueError("unexpected EOF in domain")
        if tok.kind == "NUM":
            start = int(self.advance().text)
            op = self.advance().text
            end = int(self.advance().text)
            return RangeDomain(start, end, op == "..=")
        return TypeDomain(self.advance().text)

    def _parse_set_domain(self) -> SetDomain:
        self.expect("{")
        elems: list[Any] = []
        while self.peek() and self.peek().text != "}":
            elems.append(self.parse_expr())
            if self.peek() and self.peek().text == ",":
                self.advance()
            else:
                break
        self.expect("}")
        return SetDomain(tuple(elems))

    def parse_primary(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise ValueError("unexpected EOF in expression")
        if tok.text == "if":
            self.advance()
            cond = self.parse_expr()
            then_b = self.parse_block_expr()
            self.expect("else")
            if self.peek() and self.peek().text == "if":
                else_b = self.parse_primary()
            else:
                else_b = self.parse_block_expr()
            return IfExpr(cond, then_b, else_b)
        if tok.text == "all":
            self.advance()
            var = self.advance().text
            self.expect("in")
            domain = self._parse_set_domain()
            body = self.parse_block_expr()
            return AllQuantExpr(var, domain, body)
        if tok.text == "any":
            self.advance()
            if self.peek() and self.peek().text == "{":
                self.expect("{")
                branches: list[Any] = []
                while self.peek() and self.peek().text != "}":
                    branches.append(self.parse_expr())
                    if self.peek() and self.peek().text == ",":
                        self.advance()
                    else:
                        break
                self.expect("}")
                return AnyBlockExpr(tuple(branches))
            var = self.advance().text
            if self.peek() and self.peek().text == ":":
                self.advance()
                domain = self._parse_range_or_type_domain()
            elif self.peek() and self.peek().text == "in":
                self.advance()
                domain = self._parse_set_domain()
            else:
                raise ValueError(f"malformed `any` binder at line {tok.line}")
            body = self.parse_block_expr()
            return AnyBindExpr(var, domain, body)
        if tok.text == "fn":
            self.advance()
            self.expect("(")
            params: list[str] = []
            while self.peek() and self.peek().text != ")":
                params.append(self.advance().text)
                if self.peek() and self.peek().text == ":":
                    self.advance()
                    self._skip_type()
                if self.peek() and self.peek().text == ",":
                    self.advance()
                else:
                    break
            self.expect(")")
            body = self.parse_block_expr()
            return LambdaExpr(tuple(params), body)
        if tok.text == "[":
            self.advance()
            elems: list[Any] = []
            while self.peek() and self.peek().text != "]":
                elems.append(self.parse_expr())
                if self.peek() and self.peek().text == ",":
                    self.advance()
                else:
                    break
            self.expect("]")
            return ListLitExpr(tuple(elems))
        if tok.text == "{":
            self.advance()
            elems = []
            while self.peek() and self.peek().text != "}":
                elems.append(self.parse_expr())
                if self.peek() and self.peek().text == ",":
                    self.advance()
                else:
                    break
            self.expect("}")
            return SetLitExpr(tuple(elems))
        if tok.text == "(":
            self.advance()
            inner = self.parse_expr()
            self.expect(")")
            return inner
        if tok.kind == "NUM":
            return IntLit(int(self.advance().text))
        if tok.kind == "IDENT":
            name = self.advance().text
            if name == "true":
                return BoolLit(True)
            if name == "false":
                return BoolLit(False)
            if self.peek() and self.peek().text == "(":
                args = self._parse_arg_list()
                return CallExpr(name, args)
            if (
                (name == "Self" or name in self.struct_names)
                and self.peek()
                and self.peek().text == "{"
            ):
                self.expect("{")
                base = None
                fields: list[tuple[str, Any]] = []
                while self.peek() and self.peek().text != "}":
                    if self.peek().text == "..":
                        self.advance()
                        base = self.parse_expr()
                    else:
                        fname = self.advance().text
                        if self.peek() and self.peek().text == ":":
                            self.advance()
                            fval = self.parse_expr()
                        else:
                            fval = IdentExpr(fname)
                        fields.append((fname, fval))
                    if self.peek() and self.peek().text == ",":
                        self.advance()
                    else:
                        break
                self.expect("}")
                return StructLitExpr(name, base, tuple(fields))
            return IdentExpr(name)
        raise ValueError(f"unexpected token `{tok.text}` at line {tok.line}")


def _collect_ast_metadata(
    expr: Any, outcome_variants: frozenset[str]
) -> tuple[list[Any], bool, set[str], bool, bool]:
    requires: list[Any] = []
    has_cond = False
    outcomes: set[str] = set()
    uses_possibly = False
    uses_eventually = False
    local_outcomes: dict[str, set[str]] = {}

    def walk(node: Any) -> None:
        nonlocal has_cond, uses_possibly, uses_eventually
        if isinstance(node, RequireExpr):
            requires.append(node.cond)
            walk(node.cond)
            walk(node.body)
        elif isinstance(node, RequireLetSomeExpr):
            requires.append(node.value)
            walk(node.value)
            walk(node.body)
        elif isinstance(node, LetExpr):
            found: set[str] = set()
            _collect_outcome_idents(node.value, outcome_variants, found, local_outcomes)
            if found:
                local_outcomes[node.name] = found
            walk(node.value)
            walk(node.body)
        elif isinstance(node, IfExpr):
            has_cond = True
            walk(node.cond)
            walk(node.then_branch)
            walk(node.else_branch)
        elif isinstance(node, AnyBlockExpr):
            for b in node.branches:
                walk(b)
        elif isinstance(node, AnyBindExpr):
            walk(node.body)
        elif isinstance(node, AllQuantExpr):
            walk(node.body)
        elif isinstance(node, StructLitExpr):
            if node.base is not None:
                walk(node.base)
            for fname, fval in node.fields:
                if fname == "outcome":
                    _collect_outcome_idents(fval, outcome_variants, outcomes, local_outcomes)
                walk(fval)
        elif isinstance(node, CallExpr):
            if node.callee == "possibly":
                uses_possibly = True
            elif node.callee == "eventually":
                uses_eventually = True
            for a in node.args:
                walk(a)
        elif isinstance(node, MethodCallExpr):
            walk(node.receiver)
            for a in node.args:
                walk(a)
        elif isinstance(node, LambdaExpr):
            walk(node.body)
        elif isinstance(node, BinOpExpr):
            walk(node.left)
            walk(node.right)
        elif isinstance(node, UnaryOpExpr):
            walk(node.operand)
        elif isinstance(node, FieldAccessExpr):
            walk(node.obj)
        elif isinstance(node, IndexExpr):
            walk(node.obj)
            walk(node.index)
        elif isinstance(node, (ListLitExpr, SetLitExpr)):
            for el in node.elements:
                walk(el)

    walk(expr)
    return requires, has_cond, outcomes, uses_possibly, uses_eventually


def _collect_outcome_idents(
    node: Any,
    outcome_variants: frozenset[str],
    out: set[str],
    local_outcomes: dict[str, set[str]],
) -> None:
    if isinstance(node, IdentExpr):
        if node.name in outcome_variants:
            out.add(node.name)
        elif node.name in local_outcomes:
            out.update(local_outcomes[node.name])
    elif isinstance(node, IfExpr):
        _collect_outcome_idents(node.then_branch, outcome_variants, out, local_outcomes)
        _collect_outcome_idents(node.else_branch, outcome_variants, out, local_outcomes)


def _parse_spock_param_names(tokens: list[Token], open_paren: int, close_paren: int) -> tuple[str, ...]:
    params: list[str] = []
    idx = open_paren + 1
    while idx < close_paren:
        tok = tokens[idx]
        if tok.kind == "IDENT":
            params.append(tok.text)
            idx += 1
            while idx < close_paren and tokens[idx].text != ",":
                if tokens[idx].text == "<":
                    idx = _skip_rust_generics(tokens, idx)
                else:
                    idx += 1
        if idx < close_paren and tokens[idx].text == ",":
            idx += 1
        else:
            idx += 1
    return tuple(params)


def _parse_spock_list_items(tokens: list[Token], open_brack: int, close_brack: int) -> tuple[str, ...]:
    items: list[str] = []
    idx = open_brack + 1
    while idx < close_brack:
        if (
            tokens[idx].kind == "IDENT"
            and idx + 2 < close_brack
            and tokens[idx + 1].text == "::"
            and tokens[idx + 2].kind == "IDENT"
        ):
            items.append(tokens[idx + 2].text)
            idx += 3
            continue
        idx += 1
    return tuple(items)


def _parse_spock_fn_decl(
    tokens: list[Token],
    name: str,
    params: tuple[str, ...],
    open_brace: int,
    close_brace: int,
    is_action: bool,
    outcome_variants: frozenset[str],
    struct_names: frozenset[str],
) -> SpockFnDecl:
    body_text = _tokens_text(tokens[open_brace + 1 : close_brace])
    body_ast = _SpockExprParser(
        tokens, open_brace, close_brace + 1, struct_names
    ).parse_block_expr()
    reqs, has_cond, outcomes, uses_poss, uses_ev = _collect_ast_metadata(
        body_ast, outcome_variants
    )
    return SpockFnDecl(
        name=name,
        params=params,
        body=body_ast,
        body_text=body_text,
        is_action=is_action,
        require_exprs=tuple(reqs),
        has_conditional=has_cond,
        outcomes_produced=frozenset(outcomes),
        uses_possibly=uses_poss,
        uses_eventually=uses_ev,
    )


def parse_spock_spec(source: str, path: str = "<memory>") -> ParsedSpockSpec:
    tokens = _tokenize_spock(source)
    consts: dict[str, str] = {}
    range_types: dict[str, RangeDomain] = {}
    sum_types: dict[str, tuple[str, ...]] = {}
    structs: dict[str, tuple[str, ...]] = {}
    helper_fns: dict[str, SpockFnDecl] = {}
    actions: dict[str, SpockFnDecl] = {}
    predicates: dict[str, SpockFnDecl] = {}
    models: dict[str, SpockModel] = {}

    top_keywords = {"const", "type", "struct", "fn", "impl", "model"}
    idx = 0
    n = len(tokens)
    impl_spans: list[tuple[int, int]] = []
    helper_spans: list[tuple[str, tuple[str, ...], int, int]] = []

    while idx < n:
        tok = tokens[idx]
        if (
            tok.text == "const"
            and idx + 3 < n
            and tokens[idx + 1].kind == "IDENT"
            and tokens[idx + 2].text == ":"
        ):
            consts[tokens[idx + 1].text] = tokens[idx + 3].text
            while idx < n and tokens[idx].text != ";":
                idx += 1
            idx += 1
            continue
        if (
            tok.text == "type"
            and idx + 3 < n
            and tokens[idx + 1].kind == "IDENT"
            and tokens[idx + 2].text == "="
        ):
            type_name = tokens[idx + 1].text
            idx += 3
            if idx < n and tokens[idx].text == "|":
                variants: list[str] = []
                while idx < n:
                    if tokens[idx].text == "|":
                        idx += 1
                        if idx < n and tokens[idx].kind == "IDENT":
                            variants.append(tokens[idx].text)
                            idx += 1
                            continue
                    if tokens[idx].text in top_keywords:
                        break
                    if tokens[idx].text == ";":
                        idx += 1
                        break
                    idx += 1
                sum_types[type_name] = tuple(variants)
            else:
                if (
                    idx + 2 < n
                    and tokens[idx].kind == "NUM"
                    and tokens[idx + 1].text in {"..", "..="}
                    and tokens[idx + 2].kind == "NUM"
                ):
                    range_types[type_name] = RangeDomain(
                        int(tokens[idx].text),
                        int(tokens[idx + 2].text),
                        tokens[idx + 1].text == "..=",
                    )
                while idx < n and tokens[idx].text != ";":
                    idx += 1
                idx += 1
            continue
        if tok.text == "struct" and idx + 2 < n and tokens[idx + 1].kind == "IDENT":
            struct_name = tokens[idx + 1].text
            if tokens[idx + 2].text == "{":
                close_s = _match_delim(tokens, idx + 2, "{", "}")
                fields: list[str] = []
                j = idx + 3
                while j < close_s:
                    if tokens[j].kind == "IDENT" and j + 1 < close_s and tokens[j + 1].text == ":":
                        fields.append(tokens[j].text)
                    j += 1
                structs[struct_name] = tuple(fields)
                idx = close_s + 1
                continue
        if (
            tok.text == "fn"
            and idx + 2 < n
            and tokens[idx + 1].kind == "IDENT"
            and tokens[idx + 2].text == "("
        ):
            fn_name = tokens[idx + 1].text
            close_p = _match_delim(tokens, idx + 2, "(", ")")
            params = _parse_spock_param_names(tokens, idx + 2, close_p)
            k = close_p + 1
            while k < n and tokens[k].text != "{":
                k += 1
            if k < n and tokens[k].text == "{":
                close_f = _match_delim(tokens, k, "{", "}")
                helper_spans.append((fn_name, params, k, close_f))
                idx = close_f + 1
                continue
        if tok.text == "impl":
            while idx < n and tokens[idx].text != "{":
                idx += 1
            if idx < n and tokens[idx].text == "{":
                close_i = _match_delim(tokens, idx, "{", "}")
                impl_spans.append((idx, close_i))
                idx = close_i + 1
            continue
        if (
            tok.text == "model"
            and idx + 2 < n
            and tokens[idx + 1].kind == "IDENT"
            and tokens[idx + 2].text == "{"
        ):
            model_name = tokens[idx + 1].text
            close_m = _match_delim(tokens, idx + 2, "{", "}")
            parent: str | None = None
            overrides: dict[str, Any] = {}
            init_action: str | None = None
            next_action: str | None = None
            constraints: tuple[str, ...] = ()
            invariants: tuple[str, ...] = ()
            step_props: tuple[str, ...] = ()
            props: tuple[str, ...] = ()
            expect_kind: str | None = None
            expect_target: str | None = None
            j = idx + 3
            while j < close_m:
                t = tokens[j]
                if t.text == ".." and j + 1 < close_m and tokens[j + 1].kind == "IDENT":
                    parent = tokens[j + 1].text
                    j += 2
                    if j < close_m and tokens[j].text == ";":
                        j += 1
                    continue
                if (
                    t.text == "const"
                    and j + 3 < close_m
                    and tokens[j + 1].kind == "IDENT"
                    and tokens[j + 2].text == "="
                ):
                    raw_val = tokens[j + 3].text
                    if raw_val == "true":
                        overrides[tokens[j + 1].text] = True
                    elif raw_val == "false":
                        overrides[tokens[j + 1].text] = False
                    elif raw_val.isdigit():
                        overrides[tokens[j + 1].text] = int(raw_val)
                    else:
                        overrides[tokens[j + 1].text] = raw_val
                    while j < close_m and tokens[j].text != ";":
                        j += 1
                    j += 1
                    continue
                if t.text in {"init", "next"} and j + 4 < close_m and tokens[j + 1].text == "=":
                    if tokens[j + 3].text == "::":
                        if t.text == "init":
                            init_action = tokens[j + 4].text
                        else:
                            next_action = tokens[j + 4].text
                        j += 5
                        continue
                if (
                    t.text in {"constraints", "invariants", "step_properties", "properties"}
                    and j + 2 < close_m
                    and tokens[j + 1].text == "="
                    and tokens[j + 2].text == "["
                ):
                    close_b = _match_delim(tokens, j + 2, "[", "]")
                    parsed_items = _parse_spock_list_items(tokens, j + 2, close_b)
                    if t.text == "constraints":
                        constraints = parsed_items
                    elif t.text == "invariants":
                        invariants = parsed_items
                    elif t.text == "step_properties":
                        step_props = parsed_items
                    else:
                        props = parsed_items
                    j = close_b + 1
                    continue
                if (
                    t.text == "expect"
                    and j + 3 < close_m
                    and tokens[j + 1].text == "="
                    and tokens[j + 2].kind == "IDENT"
                    and tokens[j + 3].text == "("
                ):
                    expect_kind = tokens[j + 2].text
                    close_p = _match_delim(tokens, j + 3, "(", ")")
                    inner = _parse_spock_list_items(tokens, j + 3, close_p)
                    expect_target = inner[0] if inner else None
                    j = close_p + 1
                    continue
                j += 1
            models[model_name] = SpockModel(
                name=model_name,
                parent=parent,
                const_overrides=overrides,
                init_action=init_action,
                next_action=next_action,
                constraints=constraints,
                invariants=invariants,
                step_properties=step_props,
                properties=props,
                expect_kind=expect_kind,
                expect_target=expect_target,
            )
            idx = close_m + 1
            continue
        idx += 1

    outcome_variants = frozenset(sum_types.get("Outcome", ()))
    struct_names = frozenset(structs.keys())
    for fn_name, params, open_f, close_f in helper_spans:
        helper_fns[fn_name] = _parse_spock_fn_decl(
            tokens, fn_name, params, open_f, close_f, False, outcome_variants, struct_names
        )

    for open_i, close_i in impl_spans:
        j = open_i + 1
        while j < close_i:
            if (
                tokens[j].text in {"action", "fn"}
                and j + 2 < close_i
                and tokens[j + 1].kind == "IDENT"
                and tokens[j + 2].text == "("
            ):
                is_action = tokens[j].text == "action"
                decl_name = tokens[j + 1].text
                close_p = _match_delim(tokens, j + 2, "(", ")")
                params = _parse_spock_param_names(tokens, j + 2, close_p)
                k = close_p + 1
                while k < close_i and tokens[k].text != "{":
                    k += 1
                if k < close_i and tokens[k].text == "{":
                    close_b = _match_delim(tokens, k, "{", "}")
                    decl = _parse_spock_fn_decl(
                        tokens,
                        decl_name,
                        params,
                        k,
                        close_b,
                        is_action,
                        outcome_variants,
                        struct_names,
                    )
                    if is_action:
                        actions[decl_name] = decl
                    else:
                        predicates[decl_name] = decl
                    j = close_b + 1
                    continue
            j += 1

    return ParsedSpockSpec(
        path=path,
        consts=consts,
        range_types=range_types,
        sum_types=sum_types,
        structs=structs,
        helper_fns=helper_fns,
        actions=actions,
        predicates=predicates,
        models=models,
    )


class _SpockStructVal(NamedTuple):
    type_name: str
    values: tuple[Any, ...]


class _SpockSome(NamedTuple):
    value: Any


class _SpockAstEvaluator:
    def __init__(self, spec: ParsedSpockSpec, const_env: dict[str, Any]) -> None:
        self.spec = spec
        self.const_env = const_env
        self.struct_field_index: dict[str, dict[str, int]] = {
            sname: {fname: i for i, fname in enumerate(fields)}
            for sname, fields in spec.structs.items()
        }
        self.enum_values: set[str] = set()
        for variants in spec.sum_types.values():
            self.enum_values.update(variants)
        self.action_fires: dict[str, int] = {
            name: 0 for name in spec.actions if name not in {"init", "next"}
        }

    def field_of(self, val: _SpockStructVal, field: str) -> Any:
        return val.values[self.struct_field_index[val.type_name][field]]

    def _resolve_domain(self, domain: Any, env: dict[str, Any]) -> list[Any]:
        if isinstance(domain, RangeDomain):
            stop = domain.end + 1 if domain.inclusive else domain.end
            return list(range(domain.start, stop))
        if isinstance(domain, TypeDomain):
            if domain.type_name in self.spec.range_types:
                rng = self.spec.range_types[domain.type_name]
                stop = rng.end + 1 if rng.inclusive else rng.end
                return list(range(rng.start, stop))
            if domain.type_name in self.spec.sum_types:
                return list(self.spec.sum_types[domain.type_name])
            if domain.type_name == "Bool":
                return [False, True]
            raise ValueError(f"unknown Spock domain type `{domain.type_name}`")
        if isinstance(domain, SetDomain):
            return [self.eval_pure(el, env) for el in domain.elements]
        raise ValueError(f"unsupported Spock domain {domain!r}")

    def eval_pure(self, expr: Any, env: dict[str, Any]) -> Any:
        if isinstance(expr, IntLit):
            return expr.value
        if isinstance(expr, BoolLit):
            return expr.value
        if isinstance(expr, IdentExpr):
            if expr.name == "None":
                return None
            if expr.name in env:
                return env[expr.name]
            if expr.name in self.const_env:
                return self.const_env[expr.name]
            if expr.name in self.enum_values:
                return expr.name
            raise KeyError(f"unbound Spock identifier `{expr.name}`")
        if isinstance(expr, FieldAccessExpr):
            obj = self.eval_pure(expr.obj, env)
            return self.field_of(obj, expr.field)
        if isinstance(expr, IndexExpr):
            seq = self.eval_pure(expr.obj, env)
            idx = self.eval_pure(expr.index, env)
            return seq[idx]
        if isinstance(expr, ListLitExpr):
            return tuple(self.eval_pure(el, env) for el in expr.elements)
        if isinstance(expr, SetLitExpr):
            return frozenset(self.eval_pure(el, env) for el in expr.elements)
        if isinstance(expr, UnaryOpExpr):
            val = self.eval_pure(expr.operand, env)
            if expr.op == "!":
                return not val
            if expr.op == "-":
                return -val
            raise ValueError(f"unknown unary op `{expr.op}`")
        if isinstance(expr, BinOpExpr):
            if expr.op == "&&":
                return bool(self.eval_pure(expr.left, env)) and bool(self.eval_pure(expr.right, env))
            if expr.op == "||":
                return bool(self.eval_pure(expr.left, env)) or bool(self.eval_pure(expr.right, env))
            if expr.op == "==>":
                return (not bool(self.eval_pure(expr.left, env))) or bool(self.eval_pure(expr.right, env))
            left = self.eval_pure(expr.left, env)
            right = self.eval_pure(expr.right, env)
            if expr.op == "==":
                return left == right
            if expr.op == "!=":
                return left != right
            if expr.op == "<":
                return left < right
            if expr.op == "<=":
                return left <= right
            if expr.op == ">":
                return left > right
            if expr.op == ">=":
                return left >= right
            if expr.op == "+":
                return left + right
            if expr.op == "-":
                return left - right
            if expr.op == "*":
                return left * right
            if expr.op == "/":
                return left // right
            if expr.op == "in":
                return left in right
            raise ValueError(f"unknown binary op `{expr.op}`")
        if isinstance(expr, IfExpr):
            branch = expr.then_branch if self.eval_pure(expr.cond, env) else expr.else_branch
            return self.eval_pure(branch, env)
        if isinstance(expr, LetExpr):
            new_env = dict(env)
            new_env[expr.name] = self.eval_pure(expr.value, env)
            return self.eval_pure(expr.body, new_env)
        if isinstance(expr, AllQuantExpr):
            for val in self._resolve_domain(expr.domain, env):
                new_env = dict(env)
                new_env[expr.var] = val
                if not self.eval_pure(expr.body, new_env):
                    return False
            return True
        if isinstance(expr, CallExpr):
            if expr.callee == "Some":
                return _SpockSome(self.eval_pure(expr.args[0], env))
            fn = self.spec.helper_fns.get(expr.callee)
            if fn is None:
                raise KeyError(f"unknown Spock helper fn `{expr.callee}`")
            call_env = {
                pname: self.eval_pure(arg, env)
                for pname, arg in zip(fn.params, expr.args, strict=True)
            }
            return self.eval_pure(fn.body, call_env)
        if isinstance(expr, MethodCallExpr):
            recv = self.eval_pure(expr.receiver, env)
            if expr.method == "len":
                return len(recv)
            if expr.method == "push":
                return (*recv, self.eval_pure(expr.args[0], env))
            if expr.method == "update":
                i = self.eval_pure(expr.args[0], env)
                v = self.eval_pure(expr.args[1], env)
                lst = list(recv)
                lst[i] = v
                return tuple(lst)
            raise KeyError(f"unknown pure Spock method `{expr.method}`")
        if isinstance(expr, StructLitExpr):
            target_type = "State" if expr.type_name == "Self" else expr.type_name
            fmap = self.struct_field_index[target_type]
            if expr.base is not None:
                base_struct = self.eval_pure(expr.base, env)
                values = list(base_struct.values)
            else:
                values = [None] * len(fmap)
            for fname, fval in expr.fields:
                values[fmap[fname]] = self.eval_pure(fval, env)
            return _SpockStructVal(target_type, tuple(values))
        raise ValueError(f"unsupported pure Spock AST node {expr!r}")

    def eval_action(self, expr: Any, env: dict[str, Any]) -> list[_SpockStructVal]:
        if isinstance(expr, RequireExpr):
            if not self.eval_pure(expr.cond, env):
                return []
            return self.eval_action(expr.body, env)
        if isinstance(expr, RequireLetSomeExpr):
            val = self.eval_pure(expr.value, env)
            if not isinstance(val, _SpockSome):
                return []
            new_env = dict(env)
            new_env[expr.var] = val.value
            return self.eval_action(expr.body, new_env)
        if isinstance(expr, LetExpr):
            new_env = dict(env)
            new_env[expr.name] = self.eval_pure(expr.value, env)
            return self.eval_action(expr.body, new_env)
        if isinstance(expr, IfExpr):
            branch = expr.then_branch if self.eval_pure(expr.cond, env) else expr.else_branch
            return self.eval_action(branch, env)
        if isinstance(expr, AnyBlockExpr):
            results: list[_SpockStructVal] = []
            for branch in expr.branches:
                results.extend(self.eval_action(branch, env))
            return results
        if isinstance(expr, AnyBindExpr):
            results = []
            for val in self._resolve_domain(expr.domain, env):
                new_env = dict(env)
                new_env[expr.var] = val
                results.extend(self.eval_action(expr.body, new_env))
            return results
        if isinstance(expr, MethodCallExpr):
            recv = self.eval_pure(expr.receiver, env)
            act = self.spec.actions[expr.method]
            call_env: dict[str, Any] = {act.params[0]: recv}
            for pname, arg in zip(act.params[1:], expr.args, strict=True):
                call_env[pname] = self.eval_pure(arg, env)
            out = self.eval_action(act.body, call_env)
            if out and expr.method in self.action_fires:
                self.action_fires[expr.method] += len(out)
            return out
        if isinstance(expr, StructLitExpr):
            return [self.eval_pure(expr, env)]
        raise ValueError(f"unsupported Spock action AST node {expr!r}")

    def eval_witness(self, pred: SpockFnDecl, state: _SpockStructVal) -> bool:
        body = pred.body
        if not isinstance(body, CallExpr) or body.callee != "possibly" or len(body.args) != 1:
            raise ValueError(f"witness `{pred.name}` must be `possibly(fn(s: State) {{ ... }})`")
        lam = body.args[0]
        if not isinstance(lam, LambdaExpr) or len(lam.params) != 1:
            raise ValueError(f"witness `{pred.name}` lambda must take 1 state parameter")
        return bool(self.eval_pure(lam.body, {lam.params[0]: state}))


def _resolve_model(spec: ParsedSpockSpec, model_name: str) -> SpockModel:
    chain: list[SpockModel] = []
    cur: str | None = model_name
    seen: set[str] = set()
    while cur is not None:
        if cur in seen:
            raise ValueError(f"cyclic Spock model inheritance at `{cur}`")
        seen.add(cur)
        model = spec.models[cur]
        chain.append(model)
        cur = model.parent
    chain.reverse()

    overrides: dict[str, Any] = {}
    init_action: str | None = None
    next_action: str | None = None
    constraints: tuple[str, ...] = ()
    invariants: tuple[str, ...] = ()
    step_props: tuple[str, ...] = ()
    props: tuple[str, ...] = ()
    expect_kind: str | None = None
    expect_target: str | None = None
    for m in chain:
        overrides.update(m.const_overrides)
        if m.init_action is not None:
            init_action = m.init_action
        if m.next_action is not None:
            next_action = m.next_action
        if m.constraints:
            constraints = m.constraints
        if m.invariants:
            invariants = m.invariants
        if m.step_properties:
            step_props = m.step_properties
        if m.properties:
            props = m.properties
        expect_kind = m.expect_kind
        expect_target = m.expect_target

    return SpockModel(
        name=model_name,
        parent=spec.models[model_name].parent,
        const_overrides=overrides,
        init_action=init_action,
        next_action=next_action,
        constraints=constraints,
        invariants=invariants,
        step_properties=step_props,
        properties=props,
        expect_kind=expect_kind,
        expect_target=expect_target,
    )


def run_spock_bfs(
    spec: ParsedSpockSpec,
    model_name: str,
    *,
    witness_model: str | None = None,
    max_states: int = 12000,
    stop_at_cap: bool = False,
) -> BfsSummary:
    resolved = _resolve_model(spec, model_name)
    if resolved.init_action is None or resolved.next_action is None:
        raise ValueError(f"model `{model_name}` missing init or next action")
    evaluator = _SpockAstEvaluator(spec, resolved.const_overrides)
    init_decl = spec.actions[resolved.init_action]
    next_decl = spec.actions[resolved.next_action]
    constraint_decls = [spec.predicates[name] for name in resolved.constraints]
    inv_decls = [(name, spec.predicates[name]) for name in resolved.invariants]
    step_decls = [(name, spec.predicates[name]) for name in resolved.step_properties]
    witness_names: tuple[str, ...] = ()
    if witness_model is not None and witness_model in spec.models:
        witness_names = _resolve_model(spec, witness_model).properties
    witness_decls = [(name, spec.predicates[name]) for name in witness_names]

    def within_constraints(st: _SpockStructVal) -> bool:
        return all(
            evaluator.eval_pure(c.body, {c.params[0]: st}) for c in constraint_decls
        )

    initial_states = [
        st for st in evaluator.eval_action(init_decl.body, {}) if within_constraints(st)
    ]
    violations: dict[str, int] = {
        **{name: 0 for name, _ in inv_decls},
        **{name: 0 for name, _ in step_decls},
    }
    witnesses: dict[str, bool] = {name: False for name, _ in witness_decls}
    outcomes_seen: set[str] = set()
    has_outcome = "outcome" in evaluator.struct_field_index["State"]

    seen: set[_SpockStructVal] = set(initial_states)
    queue: deque[_SpockStructVal] = deque(initial_states)
    edge_count = 0
    truncated = False

    while queue:
        state = queue.popleft()
        if has_outcome:
            outcomes_seen.add(str(evaluator.field_of(state, "outcome")))
        for inv_name, inv_decl in inv_decls:
            if not evaluator.eval_pure(inv_decl.body, {inv_decl.params[0]: state}):
                violations[inv_name] += 1
        for wit_name, wit_decl in witness_decls:
            if not witnesses[wit_name] and evaluator.eval_witness(wit_decl, state):
                witnesses[wit_name] = True

        next_states = evaluator.eval_action(next_decl.body, {next_decl.params[0]: state})
        for nxt in next_states:
            if not within_constraints(nxt):
                continue
            edge_count += 1
            for sp_name, sp_decl in step_decls:
                if not evaluator.eval_pure(
                    sp_decl.body,
                    {sp_decl.params[0]: state, sp_decl.params[1]: nxt},
                ):
                    violations[sp_name] += 1
            if nxt not in seen:
                if len(seen) >= max_states:
                    if stop_at_cap:
                        truncated = True
                        continue
                    raise ValueError(
                        f"model `{model_name}` exceeded state cap {max_states}"
                    )
                seen.add(nxt)
                queue.append(nxt)

    return BfsSummary(
        model=model_name,
        states=len(seen),
        transitions=edge_count,
        truncated=truncated,
        violations=violations,
        witnesses=witnesses,
        action_fires=dict(evaluator.action_fires),
        outcomes_seen=frozenset(outcomes_seen),
    )


PIPELINE_REFUSAL_MAP: dict[str, str] = {
    "InvalidEngineWindow": "RefusedStorage",
    "UnknownStorageVersion": "RefusedStorage",
    "StorageDowngrade": "RefusedStorage",
    "StorageUpgradeUnsupported": "RefusedStorage",
    "EnvelopeExceeded": "RefusedStorage",
    "ReplayDuplicate": "RefusedReplay",
    "ReplayMismatch": "RefusedReplay",
    "ReplayDigestUnbound": "RefusedReplay",
    "ReadTokenRejected": "RefusedIfc",
    "IfcClearanceDenied": "RefusedIfc",
    "ClaimAlreadyConsumed": "RefusedClaimConflict",
    "ClaimMissing": "RefusedClaimConflict",
    "ClaimAlreadyProduced": "RefusedClaimConflict",
    "ClaimPinnedElsewhere": "RefusedClaimConflict",
    "StaleGeneration": "RefusedStaleLeader",
    "VersionConflict": "RefusedVersionConflict",
    "VersionOverflow": "RefusedVersionConflict",
}

OUTBOX_ONLY_REFUSALS = frozenset({"RefusedStaleOutbox"})

REQUIRED_PIPELINE_SIBLING_CORES = frozenset({
    "limits_core",
    "v2_replay_core",
    "read_token_check",
    "ifc_core",
    "v2_claims_core",
    "commit_versions",
    "timer_schedule",
})

REQUIRED_STAGE_ORDER = (
    "check_storage_and_envelope",
    "check_replay_and_auth",
    "check_read_and_ifc",
    "check_claims_stage",
    "check_versions_and_sources",
    "retry_attempt",
)

REQUIRED_ANNOTATED_HELPERS = (
    "map_storage_refusal",
    "map_replay_refusal",
    "map_ifc_refusal",
    "map_claim_refusal",
    "map_version_refusal",
    "witness_call",
)


def _is_trivial_verus_spec(spec_text: str) -> bool:
    idx = spec_text.find("ensures")
    if idx == -1:
        return True
    after = spec_text[idx + len("ensures") :].strip(" ,()")
    if after in {"", "true"}:
        return True
    return "true ||" in after or "|| true" in after


def _check_non_trivial_verus_spec(
    errors: list[str],
    label: str,
    rust_core: ParsedRustCore,
    fn_name: str,
    required_terms: tuple[str, ...] = (),
) -> RustFunction | None:
    fn = rust_core.exec_functions.get(fn_name)
    if fn is None:
        errors.append(f"{label}: missing Verus function `{fn_name}` in {rust_core.path}")
        return None
    if not fn.has_verus_spec:
        errors.append(f"{label}: `{fn_name}` in {rust_core.path} is missing `verus_spec`")
        return fn
    if _is_trivial_verus_spec(fn.verus_spec_text):
        errors.append(
            f"{label}: `{fn_name}` in {rust_core.path} has vacuous/weakened `verus_spec`: `{fn.verus_spec_text}`"
        )
        return fn
    for term in required_terms:
        if term not in fn.verus_spec_text:
            errors.append(
                f"{label}: `{fn_name}` `verus_spec` in {rust_core.path} missing required contract term `{term}`"
            )
    return fn


def _extract_err_wildcard_arm_expr(body_text: str) -> str | None:
    toks = body_text.split()
    n = len(toks)
    for i in range(n - 4):
        if toks[i : i + 5] == ["Err", "(", "_", ")", "=>"]:
            j = i + 5
            depth = 0
            expr_toks: list[str] = []
            while j < n:
                t = toks[j]
                if t in {"(", "{", "["}:
                    depth += 1
                elif t in {")", "}", "]"}:
                    if depth == 0:
                        break
                    depth -= 1
                elif t == "," and depth == 0:
                    break
                expr_toks.append(t)
                j += 1
            return " ".join(expr_toks)
    return None


def _check_pipeline_semantics(
    errors: list[str],
    label: str,
    pipeline_rs: ParsedRustCore,
) -> None:
    missing_cores = REQUIRED_PIPELINE_SIBLING_CORES - pipeline_rs.sibling_cores
    if missing_cores:
        errors.append(
            f"{label}: pipeline_compose_core.rs missing real sibling cores: {sorted(missing_cores)}"
        )
    if pipeline_rs.unconditional_path_mods:
        errors.append(
            f"{label}: unconditional `#[path]` modules risk duplicate_mod: {sorted(pipeline_rs.unconditional_path_mods)}"
        )

    input_fields = pipeline_rs.structs.get("ComposedCommitInput", ())
    if "call" in input_fields:
        errors.append(
            f"{label}: `ComposedCommitInput` must not carry an independent `call` field separate from `submitted_call.identity`"
        )
    if "inputs" in input_fields or "approved_input" not in input_fields or "submitted_payload" not in input_fields:
        errors.append(
            f"{label}: `ComposedCommitInput` must bind replay and authorization to shared `submitted_payload` and `approved_input`"
        )

    for fn_name, fn in pipeline_rs.exec_functions.items():
        if fn.is_pub and fn_name != "decide_composed_commit" and "ComposedCommitReceipt" in fn.return_type:
            errors.append(
                f"{label}: public function `{fn_name}` must not mint or return `ComposedCommitReceipt`"
            )

    for helper in REQUIRED_ANNOTATED_HELPERS:
        _check_non_trivial_verus_spec(errors, label, pipeline_rs, helper)

    decide_fn = _check_non_trivial_verus_spec(
        errors,
        label,
        pipeline_rs,
        "decide_composed_commit",
        required_terms=("decide_composed_commit_spec", "all_stages_admit_spec", "receipt_satisfies_contract"),
    )
    if decide_fn is not None:
        positions: list[int] = []
        for stage in REQUIRED_STAGE_ORDER:
            try:
                positions.append(decide_fn.calls.index(stage))
            except ValueError:
                errors.append(
                    f"{label}: `decide_composed_commit` does not call required stage `{stage}`"
                )
        if len(positions) == len(REQUIRED_STAGE_ORDER) and positions != sorted(positions):
            errors.append(
                f"{label}: `decide_composed_commit` stage order violates production order {REQUIRED_STAGE_ORDER}"
            )

    for spec_name in ("all_stages_admit_spec", "receipt_satisfies_contract"):
        body = pipeline_rs.spec_functions.get(spec_name)
        if body is None:
            errors.append(f"{label}: missing `spec fn {spec_name}` in {pipeline_rs.path}")
        elif "true ||" in body or "|| true" in body:
            errors.append(f"{label}: `{spec_name}` weakened with `true ||`")

    all_stages = pipeline_rs.spec_functions.get("all_stages_admit_spec", "")
    for req_spec in (
        "storage_order_spec",
        "envelope_bound_admits",
        "decide_replay_spec",
        "submitted_call . identity",
        "authorized_call_matches",
        "read_token_spec",
        "expected_link_edge_visible",
        "claims_stage_spec",
        "active_generation",
        "request_generation",
        "observation",
        "publication_sources_current_spec",
    ):
        if req_spec not in all_stages:
            errors.append(
                f"{label}: `all_stages_admit_spec` missing required stage predicate `{req_spec}`"
            )

    ifc_fn = _check_non_trivial_verus_spec(
        errors, label, pipeline_rs, "check_read_and_ifc", required_terms=("ifc_stage_spec",)
    )
    if ifc_fn is not None:
        if "if ! read_token_check :: accepts" not in ifc_fn.body_text:
            errors.append(f"{label}: `check_read_and_ifc` missing negated guard `if !read_token_check::accepts(...)`")
        if "if ! ifc_core :: link_edge_visible" not in ifc_fn.body_text:
            errors.append(f"{label}: `check_read_and_ifc` missing negated guard `if !ifc_core::link_edge_visible(...)`")
        if "ifc_core::create_only_cleared_markings" not in ifc_fn.qualified_calls:
            errors.append(f"{label}: `check_read_and_ifc` must call `ifc_core::create_only_cleared_markings`")

    claims_fn = _check_non_trivial_verus_spec(
        errors, label, pipeline_rs, "check_claims_stage", required_terms=("claims_stage_spec",)
    )
    if claims_fn is not None:
        if "v2_claims_core::decide" not in claims_fn.qualified_calls:
            errors.append(f"{label}: `check_claims_stage` must call `v2_claims_core::decide`")
        if "v2_claims_core::alias" not in claims_fn.qualified_calls:
            errors.append(f"{label}: `check_claims_stage` must call `v2_claims_core::alias`")

    replay_fn = _check_non_trivial_verus_spec(
        errors, label, pipeline_rs, "check_replay_and_auth", required_terms=("replay_stage_spec",)
    )
    if replay_fn is not None:
        if "v2_replay_core::decide_v2_replay" not in replay_fn.qualified_calls:
            errors.append(f"{label}: `check_replay_and_auth` must call `v2_replay_core::decide_v2_replay`")
        if "input . submitted_call . identity" not in replay_fn.body_text:
            errors.append(f"{label}: `check_replay_and_auth` must bind replay identity to `input.submitted_call.identity`")
        if "to_stored_call ( & input . stored_replay , input . submitted_payload )" not in replay_fn.body_text:
            errors.append(f"{label}: `check_replay_and_auth` must bind stored replay payload comparison to `input.submitted_payload`")
        if "( input . approved_input , input . submitted_payload )" not in replay_fn.body_text:
            errors.append(f"{label}: `check_replay_and_auth` must bind authorized call payload comparison to `input.submitted_payload`")
        if "if ! v2_replay_core :: same_authorized_call" not in replay_fn.body_text:
            errors.append(f"{label}: `check_replay_and_auth` missing negated guard `if !v2_replay_core::same_authorized_call(...)`")

    ver_fn = _check_non_trivial_verus_spec(
        errors, label, pipeline_rs, "check_versions_and_sources", required_terms=("versions_stage_spec",)
    )
    if ver_fn is not None:
        if "input . active_generation == 0_u64 || input . request_generation != input . active_generation" not in ver_fn.body_text:
            errors.append(
                f"{label}: `check_versions_and_sources` missing generation equality fence `request_generation != active_generation`"
            )
        if "commit_versions::compare_version" not in ver_fn.qualified_calls:
            errors.append(f"{label}: `check_versions_and_sources` must call `commit_versions::compare_version`")
        if "v2_replay_core::check_publication_sources" not in ver_fn.qualified_calls:
            errors.append(f"{label}: `check_versions_and_sources` must call `v2_replay_core::check_publication_sources`")

    witness_fn = _check_non_trivial_verus_spec(
        errors, label, pipeline_rs, "witness_composed_commit_admits", required_terms=("r == true",)
    )
    if witness_fn is not None:
        if "bool" not in witness_fn.return_type:
            errors.append(f"{label}: `witness_composed_commit_admits` must return `bool`")
        if "r ==>" in witness_fn.verus_spec_text:
            errors.append(
                f"{label}: `witness_composed_commit_admits` must ensure unconditional `r == true`, not `r ==> ...`"
            )
        if "decide_composed_commit" not in witness_fn.calls or witness_fn.body_text.strip() == "false":
            errors.append(
                f"{label}: `witness_composed_commit_admits` must call `decide_composed_commit` (cannot be trivial `{{ false }}`)"
            )
        err_arm_expr = _extract_err_wildcard_arm_expr(witness_fn.body_text)
        if err_arm_expr != "false":
            errors.append(
                f"{label}: `witness_composed_commit_admits` `Err(_)` arm must be exact `false`, found `{err_arm_expr}`"
            )


def _check_pipeline_to_spock_outcomes(
    errors: list[str],
    label: str,
    pipeline_rs: ParsedRustCore,
    composed_spock: ParsedSpockSpec,
) -> None:
    declared_variants = pipeline_rs.enums.get("ComposedCommitRefusal")
    if declared_variants is None:
        errors.append(f"{label}: missing enum `ComposedCommitRefusal`")
        return

    reachable = _reachable_variants(pipeline_rs, "decide_composed_commit", "ComposedCommitRefusal")
    spock_outcomes = frozenset(composed_spock.sum_types.get("Outcome", ()))
    produced_by_guarded: dict[str, list[str]] = {}
    for act in composed_spock.actions.values():
        if act.name in {"init", "next"}:
            continue
        if act.require_exprs or act.has_conditional:
            for outcome in act.outcomes_produced:
                produced_by_guarded.setdefault(outcome, []).append(act.name)

    for variant in declared_variants:
        if variant not in reachable:
            errors.append(
                f"{label}: Verus variant `ComposedCommitRefusal::{variant}` is declared but unreachable from `decide_composed_commit`"
            )
        mapped = PIPELINE_REFUSAL_MAP.get(variant)
        if mapped is None:
            errors.append(
                f"{label}: Verus variant `ComposedCommitRefusal::{variant}` has no mapped Spock outcome"
            )
            continue
        if mapped not in spock_outcomes:
            errors.append(
                f"{label}: mapped Spock outcome `{mapped}` for `{variant}` missing from `type Outcome`"
            )
        elif mapped not in produced_by_guarded:
            errors.append(
                f"{label}: Spock outcome `{mapped}` is not produced by any guarded action in {composed_spock.path}"
            )

    for expected_variant in PIPELINE_REFUSAL_MAP:
        if expected_variant not in declared_variants:
            errors.append(
                f"{label}: expected Verus variant `ComposedCommitRefusal::{expected_variant}` missing from {pipeline_rs.path}"
            )

    spock_refusals = {o for o in spock_outcomes if o.startswith("Refused")}
    mapped_outcomes = set(PIPELINE_REFUSAL_MAP.values()) | set(OUTBOX_ONLY_REFUSALS)
    for outcome in sorted(spock_refusals):
        if outcome not in mapped_outcomes:
            errors.append(f"{label}: Spock refusal outcome `{outcome}` is unmapped")
        if outcome not in produced_by_guarded:
            errors.append(f"{label}: Spock refusal outcome `{outcome}` has no guarded action")

    stale_leader_actions = produced_by_guarded.get("RefusedStaleLeader", [])
    if "durable_commit" not in stale_leader_actions:
        errors.append(
            f"{label}: `RefusedStaleLeader` must be produced by commit-time `durable_commit`, found {stale_leader_actions}"
        )


def _probe_composed_refusal_polarity(
    errors: list[str],
    spock_spec: ParsedSpockSpec,
) -> None:
    resolved = _resolve_model(spock_spec, "composed_safe")
    ev = _SpockAstEvaluator(spock_spec, resolved.const_overrides)
    s0 = ev.eval_action(spock_spec.actions["init"].body, {})[0]

    def call_act(name: str, state: _SpockStructVal, *args: Any) -> list[_SpockStructVal]:
        act = spock_spec.actions[name]
        env: dict[str, Any] = {act.params[0]: state}
        for pname, arg in zip(act.params[1:], args, strict=True):
            env[pname] = arg
        return ev.eval_action(act.body, env)

    def advance_settled(state: _SpockStructVal, value: int) -> _SpockStructVal | None:
        staged = call_act("stage_commit", state, value)
        if not staged:
            return None
        committed = call_act("durable_commit", staged[0])
        if not committed:
            return None
        claimed = call_act("begin_outbox", committed[0])
        if not claimed:
            return None
        dispatched = call_act("complete_outbox", claimed[0])
        if not dispatched:
            return None
        notified = call_act("notify_live", dispatched[0])
        return notified[0] if notified else None

    s1 = advance_settled(s0, 1)
    if s1 is None:
        errors.append(f"{spock_spec.path}: unable to construct settled `durable_rev == 1` probe state")
        return
    s2 = advance_settled(s1, 2)
    if s2 is None:
        errors.append(f"{spock_spec.path}: unable to construct settled `durable_rev == 2` probe state")
        return
    settled_by_rev = {0: s0, 1: s1, 2: s2}

    for rev, state in settled_by_rev.items():
        for expected in (0, 1, 2):
            fired = bool(call_act("refuse_stale_version", state, expected))
            want = expected != rev
            if fired != want:
                errors.append(
                    f"{spock_spec.path}: `refuse_stale_version` mismatch at (durable_rev={rev}, expected={expected}): got {fired}, expected {want}"
                )
        for key_rev in (1, 2):
            fired = bool(call_act("refuse_replay_duplicate", state, key_rev))
            want = key_rev <= rev
            if fired != want:
                errors.append(
                    f"{spock_spec.path}: `refuse_replay_duplicate` mismatch at (durable_rev={rev}, key_rev={key_rev}): got {fired}, expected {want}"
                )
        for req_lvl in (1, 2):
            for actor_lvl in (0, 1):
                fired = bool(call_act("refuse_ifc_clearance", state, req_lvl, actor_lvl))
                want = req_lvl > actor_lvl
                if fired != want:
                    errors.append(
                        f"{spock_spec.path}: `refuse_ifc_clearance` mismatch at (durable_rev={rev}, required_level={req_lvl}, actor_level={actor_lvl}): got {fired}, expected {want}"
                    )
        claim_fired = bool(call_act("refuse_claim_conflict", state))
        claim_want = rev >= 1
        if claim_fired != claim_want:
            errors.append(
                f"{spock_spec.path}: `refuse_claim_conflict` mismatch at durable_rev={rev}: got {claim_fired}, expected {claim_want}"
            )
        for storage_ver in (0, 1):
            fired = bool(call_act("refuse_storage_bound", state, storage_ver))
            want = storage_ver == 0
            if fired != want:
                errors.append(
                    f"{spock_spec.path}: `refuse_storage_bound` mismatch at (durable_rev={rev}, storage_ver={storage_ver}): got {fired}, expected {want}"
                )


def _check_composed_spock_execution(
    errors: list[str],
    spock_spec: ParsedSpockSpec,
    bfs_out: dict[str, BfsSummary],
) -> None:
    base = spock_spec.models.get("composed_safe")
    if base is None:
        errors.append(f"{spock_spec.path}: missing base model `composed_safe`")
        return

    expected_targets: dict[str, str] = {
        **{inv: "invariant" for inv in base.invariants},
        **{sp: "step_property" for sp in base.step_properties},
    }
    if len(expected_targets) < 6:
        errors.append(f"{spock_spec.path}: `composed_safe` must declare >= 6 properties (including `no_lost_outbox_entry`)")

    paths_model = spock_spec.models.get("composed_paths")
    if paths_model is None or len(paths_model.properties) < 9:
        errors.append(f"{spock_spec.path}: `composed_paths` must declare all interleaving and refusal reachability witnesses")

    try:
        safe_bfs = run_spock_bfs(spock_spec, "composed_safe", witness_model="composed_paths")
    except Exception as exc:
        errors.append(f"{spock_spec.path}: AST BFS failed on `composed_safe`: {exc}")
        return
    bfs_out["composed_safe"] = safe_bfs

    if safe_bfs.states < 100 or safe_bfs.states > 5000:
        errors.append(
            f"{spock_spec.path}: `composed_safe` state count {safe_bfs.states} outside [100, 5000]"
        )
    for prop, count in safe_bfs.violations.items():
        if count != 0:
            errors.append(
                f"{spock_spec.path}: `composed_safe` violated `{prop}` ({count} times)"
            )
    for witness, reached in safe_bfs.witnesses.items():
        if not reached:
            errors.append(
                f"{spock_spec.path}: reachability witness `State::{witness}` is unreachable in `composed_safe`"
            )

    required_refusal_outcomes = set(PIPELINE_REFUSAL_MAP.values()) | set(OUTBOX_ONLY_REFUSALS)
    for outcome in sorted(required_refusal_outcomes):
        if outcome not in safe_bfs.outcomes_seen:
            errors.append(
                f"{spock_spec.path}: mapped refusal outcome `{outcome}` was never reached in `composed_safe` BFS"
            )

    for refusal_act in (
        "refuse_stale_version",
        "refuse_replay_duplicate",
        "refuse_ifc_clearance",
        "refuse_claim_conflict",
        "refuse_storage_bound",
    ):
        if safe_bfs.action_fires.get(refusal_act, 0) == 0:
            errors.append(
                f"{spock_spec.path}: refusal action `{refusal_act}` never fired in `composed_safe` BFS"
            )

    _probe_composed_refusal_polarity(errors, spock_spec)

    mutants = [
        m for m in spock_spec.models.values()
        if m.parent == "composed_safe" and m.expect_kind is not None
    ]
    covered_targets: dict[str, str] = {}
    used_flags: dict[str, str] = {}

    for mutant in mutants:
        true_flags = [flag for flag, val in mutant.const_overrides.items() if val is True]
        if len(true_flags) != 1:
            errors.append(
                f"{spock_spec.path}: mutant `{mutant.name}` must toggle exactly 1 fault const to `true`, found {true_flags}"
            )
            continue
        flag = true_flags[0]
        if flag not in spock_spec.consts:
            errors.append(f"{spock_spec.path}: mutant `{mutant.name}` toggles undeclared const `{flag}`")
        if flag in used_flags:
            errors.append(
                f"{spock_spec.path}: fault const `{flag}` reused by `{used_flags[flag]}` and `{mutant.name}`"
            )
        used_flags[flag] = mutant.name

        target = mutant.expect_target
        if target is None or target not in expected_targets:
            errors.append(f"{spock_spec.path}: mutant `{mutant.name}` has invalid expect target `{target}`")
            continue
        if mutant.expect_kind != expected_targets[target]:
            errors.append(
                f"{spock_spec.path}: mutant `{mutant.name}` expect kind `{mutant.expect_kind}` mismatches `{expected_targets[target]}`"
            )
            continue
        covered_targets[target] = mutant.name

        try:
            mut_bfs = run_spock_bfs(spock_spec, mutant.name)
        except Exception as exc:
            errors.append(f"{spock_spec.path}: AST BFS failed on mutant `{mutant.name}`: {exc}")
            continue
        bfs_out[mutant.name] = mut_bfs
        if mut_bfs.violations.get(target, 0) == 0:
            errors.append(
                f"{spock_spec.path}: mutant `{mutant.name}` FAILED to violate expected target `{target}`"
            )
        competing = {k: v for k, v in mut_bfs.violations.items() if k != target and v > 0}
        if competing:
            errors.append(
                f"{spock_spec.path}: mutant `{mutant.name}` has competing secondary violations {competing}"
            )

    for prop_name, prop_kind in expected_targets.items():
        if prop_name not in covered_targets:
            errors.append(
                f"{spock_spec.path}: {prop_kind} `State::{prop_name}` has no dedicated single-fault mutant"
            )


def _check_replay_to_cell_write(
    errors: list[str],
    label: str,
    replay_rs: ParsedRustCore,
    cell_write_spock: ParsedSpockSpec,
    composed_spock: ParsedSpockSpec,
    bfs_out: dict[str, BfsSummary],
) -> None:
    decide_fn = _check_non_trivial_verus_spec(
        errors,
        label,
        replay_rs,
        "decide_v2_replay",
        required_terms=("decide_replay_spec",),
    )
    declared = replay_rs.enums.get("V2ReplayDecision", ())
    reachable = _reachable_variants(replay_rs, "decide_v2_replay", "V2ReplayDecision")
    for variant in ("Fresh", "Replayed", "ReplayMismatch", "DeltaDigestUnbound"):
        if variant not in declared:
            errors.append(f"{label}: missing `V2ReplayDecision::{variant}` in {replay_rs.path}")
        elif variant not in reachable:
            errors.append(
                f"{label}: `V2ReplayDecision::{variant}` is unreachable from `decide_v2_replay`"
            )
    if decide_fn is not None:
        if "if ! claim_delta_bound" not in decide_fn.body_text:
            errors.append(f"{label}: `decide_v2_replay` missing guard `if !claim_delta_bound(...)`")
        if "if same_call_identity" not in decide_fn.body_text:
            errors.append(f"{label}: `decide_v2_replay` missing positive guard `if same_call_identity(...)`")
        else:
            idx_same = decide_fn.body_text.find("if same_call_identity")
            idx_rep = decide_fn.body_text.find("V2ReplayDecision :: Replayed", idx_same)
            idx_mis = decide_fn.body_text.find("V2ReplayDecision :: ReplayMismatch", idx_same)
            if idx_rep == -1 or idx_mis == -1 or idx_rep > idx_mis:
                errors.append(
                    f"{label}: `decide_v2_replay` branch polarity reversed (`Replayed` must precede `ReplayMismatch` after `if same_call_identity`)"
                )

    write_act = cell_write_spock.actions.get("write")
    reject_act = cell_write_spock.actions.get("reject")
    if write_act is None or "Applied" not in write_act.outcomes_produced or not write_act.require_exprs:
        errors.append(f"{label}: `cell_write.spock` missing guarded `write` action producing `Applied`")
    if reject_act is None or "Conflict" not in reject_act.outcomes_produced or not reject_act.require_exprs:
        errors.append(f"{label}: `cell_write.spock` missing guarded `reject` action producing `Conflict`")

    if "RefusedReplay" not in composed_spock.sum_types.get("Outcome", ()):
        errors.append(
            f"{label}: `V2ReplayDecision::Replayed` has no replay outcome in `cell_commit_reactivity_composed.spock`"
        )

    cw_bfs: BfsSummary | None = None
    try:
        cw_bfs = run_spock_bfs(cell_write_spock, "conditional_write")
    except Exception as exc:
        errors.append(f"{label}: AST BFS failed on `cell_write.spock`: {exc}")
    if cw_bfs is not None:
        bfs_out["conditional_write"] = cw_bfs
        for prop, count in cw_bfs.violations.items():
            if count != 0:
                errors.append(f"{label}: `cell_write.spock` violated `{prop}` ({count} times)")
        if cw_bfs.action_fires.get("write", 0) == 0 or cw_bfs.action_fires.get("reject", 0) == 0:
            errors.append(f"{label}: `cell_write.spock` actions did not both fire: {cw_bfs.action_fires}")

    ev = _SpockAstEvaluator(cell_write_spock, {})
    s_cur = ev.eval_action(cell_write_spock.actions["init"].body, {})[0]
    w_act = cell_write_spock.actions["write"]
    r_act = cell_write_spock.actions["reject"]
    states_by_ver: dict[int, _SpockStructVal] = {0: s_cur}
    for ver in (0, 1, 2, 3):
        nxt_list = ev.eval_action(w_act.body, {w_act.params[0]: s_cur, w_act.params[1]: ver, w_act.params[2]: 1})
        if not nxt_list:
            errors.append(f"{label}: `cell_write::write` failed to advance from version {ver}")
            break
        s_cur = nxt_list[0]
        states_by_ver[ver + 1] = s_cur
    for ver, state in states_by_ver.items():
        for expected in (0, 1, 2, 3, 4):
            for value in (1, 2):
                w_fired = bool(
                    ev.eval_action(
                        w_act.body,
                        {w_act.params[0]: state, w_act.params[1]: expected, w_act.params[2]: value},
                    )
                )
                r_fired = bool(
                    ev.eval_action(
                        r_act.body,
                        {r_act.params[0]: state, r_act.params[1]: expected, r_act.params[2]: value},
                    )
                )
                if w_fired != (expected == ver):
                    errors.append(
                        f"{label}: `cell_write::write` mismatch at (version={ver}, expected={expected}, value={value}): got {w_fired}, expected {expected == ver}"
                    )
                if r_fired != (expected != ver):
                    errors.append(
                        f"{label}: `cell_write::reject` mismatch at (version={ver}, expected={expected}, value={value}): got {r_fired}, expected {expected != ver}"
                    )


@lru_cache(maxsize=32)
def _eval_composed_spock_source_cached(
    source: str, path: str
) -> tuple[tuple[str, ...], tuple[tuple[str, BfsSummary], ...]]:
    spec = parse_spock_spec(source, path=path)
    local_errors: list[str] = []
    local_bfs: dict[str, BfsSummary] = {}
    _check_composed_spock_execution(local_errors, spec, local_bfs)
    return tuple(local_errors), tuple(local_bfs.items())


@lru_cache(maxsize=32)
def _eval_timer_spock_bfs_cached(
    source: str, path: str
) -> tuple[str | None, BfsSummary | None]:
    try:
        spec = parse_spock_spec(source, path=path)
        return None, run_spock_bfs(spec, "hosted_timers", witness_model="timer_paths")
    except Exception as exc:
        return str(exc), None


@lru_cache(maxsize=32)
def _eval_reactivity_spock_bfs_cached(
    source: str, path: str
) -> tuple[str | None, BfsSummary | None]:
    try:
        spec = parse_spock_spec(source, path=path)
        return None, run_spock_bfs(spec, "live", max_states=3000, stop_at_cap=True)
    except Exception as exc:
        return str(exc), None


def verify_correspondence_sources(
    rust_sources: dict[str, str],
    spock_sources: dict[str, str],
) -> CorrespondenceReport:
    errors: list[str] = []
    checked_pairs: list[str] = []
    bfs_summaries: dict[str, BfsSummary] = {}

    parsed_rust = {
        path: parse_rust_verus_core(src, path=path)
        for path, src in rust_sources.items()
    }
    parsed_spock: dict[str, ParsedSpockSpec] = {}
    for path, src in spock_sources.items():
        try:
            parsed_spock[path] = parse_spock_spec(src, path=path)
        except Exception as exc:
            errors.append(f"{path}: Spock parse error: {exc}")

    if errors:
        return CorrespondenceReport(
            checked_pairs=tuple(checked_pairs),
            bfs_summaries=bfs_summaries,
            errors=tuple(errors),
        )

    pipeline_path = "crates/norn-kernel/src/pipeline_compose_core.rs"
    composed_path = "formal/spock/cell_commit_reactivity_composed.spock"
    pair1_errors: list[str] = []
    _check_pipeline_semantics(pair1_errors, f"{pipeline_path} <-> {composed_path}", parsed_rust[pipeline_path])
    _check_pipeline_to_spock_outcomes(
        pair1_errors,
        f"{pipeline_path} <-> {composed_path}",
        parsed_rust[pipeline_path],
        parsed_spock[composed_path],
    )
    spock_bfs_errors, spock_bfs_items = _eval_composed_spock_source_cached(
        spock_sources[composed_path], composed_path
    )
    pair1_errors.extend(spock_bfs_errors)
    for model_name, summary in spock_bfs_items:
        bfs_summaries[model_name] = summary
    if not pair1_errors:
        checked_pairs.append(f"{pipeline_path} <-> {composed_path}")
    errors.extend(pair1_errors)

    replay_path = "crates/norn-kernel/src/action_commit/v2_replay_core.rs"
    cell_write_path = "formal/spock/cell_write.spock"
    pair2_errors: list[str] = []
    _check_replay_to_cell_write(
        pair2_errors,
        f"{replay_path} <-> {cell_write_path}",
        parsed_rust[replay_path],
        parsed_spock[cell_write_path],
        parsed_spock[composed_path],
        bfs_summaries,
    )
    if not pair2_errors:
        checked_pairs.append(f"{replay_path} <-> {cell_write_path}")
    errors.extend(pair2_errors)

    timer_path = "crates/norn-cell/src/timer_hold_core.rs"
    timers_spock_path = "formal/spock/hosted_timers.spock"
    pair3_errors: list[str] = []
    t_err, t_bfs = _eval_timer_spock_bfs_cached(spock_sources[timers_spock_path], timers_spock_path)
    if t_err is not None:
        pair3_errors.append(f"{timer_path} <-> {timers_spock_path}: AST BFS failed: {t_err}")
    else:
        assert t_bfs is not None
        bfs_summaries["hosted_timers"] = t_bfs
        _check_timer_pair_with_bfs(
            pair3_errors,
            f"{timer_path} <-> {timers_spock_path}",
            parsed_rust[timer_path],
            parsed_spock[timers_spock_path],
            t_bfs,
        )
    if not pair3_errors:
        checked_pairs.append(f"{timer_path} <-> {timers_spock_path}")
    errors.extend(pair3_errors)

    sight_path = "crates/norn-cell/src/sight_core.rs"
    reactivity_path = "formal/spock/commit_reactivity.spock"
    pair4_errors: list[str] = []
    r_err, r_bfs = _eval_reactivity_spock_bfs_cached(
        spock_sources[reactivity_path], reactivity_path
    )
    if r_err is not None:
        pair4_errors.append(f"{sight_path} <-> {reactivity_path}: AST BFS failed: {r_err}")
    else:
        assert r_bfs is not None
        bfs_summaries["live"] = r_bfs
        _check_sight_pair_with_bfs(
            pair4_errors,
            f"{sight_path} <-> {reactivity_path}",
            parsed_rust[sight_path],
            parsed_spock[reactivity_path],
            r_bfs,
        )
    if not pair4_errors:
        checked_pairs.append(f"{sight_path} <-> {reactivity_path}")
    errors.extend(pair4_errors)

    return CorrespondenceReport(
        checked_pairs=tuple(checked_pairs),
        bfs_summaries=bfs_summaries,
        errors=tuple(errors),
    )


def _check_timer_pair_with_bfs(
    errors: list[str],
    label: str,
    timer_core: ParsedRustCore,
    timer_spock: ParsedSpockSpec,
    timer_bfs: BfsSummary,
) -> None:
    required_fns = (
        ("seen_commit", ("covers_own_commit",)),
        ("spaced", ("wanted",)),
        ("stored_time", ("now",)),
        ("same_firing", ("incarnation",)),
        ("may_track", ("action",)),
        ("must_match", ("found",)),
    )
    for fn_name, terms in required_fns:
        _check_non_trivial_verus_spec(errors, label, timer_core, fn_name, required_terms=terms)

    spock_outcomes = frozenset(timer_spock.sum_types.get("Outcome", ()))
    round_act = timer_spock.actions.get("round")
    if round_act is None:
        errors.append(f"{label}: missing `round` action in {timer_spock.path}")
        return
    if not round_act.require_exprs:
        errors.append(f"{label}: `round` action in {timer_spock.path} is missing `require` guards")
    for required_outcome in ("Waiting", "Expired", "Refused"):
        if required_outcome not in spock_outcomes:
            errors.append(f"{label}: missing Spock outcome `{required_outcome}` in {timer_spock.path}")
        if required_outcome not in round_act.outcomes_produced:
            errors.append(
                f"{label}: Spock outcome `{required_outcome}` not produced by `round` in {timer_spock.path}"
            )

    base = timer_spock.models.get("hosted_timers")
    if base is None:
        errors.append(f"{label}: missing base model `hosted_timers` in {timer_spock.path}")
        return
    mutant_targets = {
        m.expect_target
        for m in timer_spock.models.values()
        if m.parent == "hosted_timers" and m.expect_target is not None
    }
    for prop in (*base.invariants, *base.step_properties):
        if prop not in mutant_targets:
            errors.append(f"{label}: `hosted_timers` property `State::{prop}` has no mutant in {timer_spock.path}")

    for prop, count in timer_bfs.violations.items():
        if count != 0:
            errors.append(f"{label}: `hosted_timers` violated `{prop}` ({count} times)")
    for act_name in ("round", "remove"):
        if timer_bfs.action_fires.get(act_name, 0) == 0:
            errors.append(f"{label}: action `{act_name}` never fired in `hosted_timers` AST BFS")
    for required_outcome in ("Waiting", "Expired", "Refused"):
        if required_outcome not in timer_bfs.outcomes_seen:
            errors.append(f"{label}: outcome `{required_outcome}` unreachable in `hosted_timers` AST BFS")


def _check_sight_pair_with_bfs(
    errors: list[str],
    label: str,
    sight_core: ParsedRustCore,
    reactivity_spock: ParsedSpockSpec,
    live_bfs: BfsSummary,
) -> None:
    _check_non_trivial_verus_spec(
        errors,
        label,
        sight_core,
        "writes_call",
        required_terms=("call_written",),
    )

    spock_outcomes = frozenset(reactivity_spock.sum_types.get("Outcome", ()))
    produced: set[str] = set()
    guarded_actions = ("commit", "unsubscribe", "begin", "send", "disconnect")
    for act_name, act in reactivity_spock.actions.items():
        if act_name in {"init", "next"}:
            continue
        produced.update(act.outcomes_produced)
        if act_name in guarded_actions and not act.require_exprs:
            errors.append(
                f"{label}: action `{act_name}` in {reactivity_spock.path} is missing `require` guard"
            )

    required_outcomes = (
        "Committed",
        "Subscribed",
        "Unsubscribed",
        "Began",
        "Sent",
        "Dropped",
        "Disconnected",
    )
    for required_outcome in required_outcomes:
        if required_outcome not in spock_outcomes:
            errors.append(
                f"{label}: missing Spock outcome `{required_outcome}` in {reactivity_spock.path}"
            )
        if required_outcome not in produced:
            errors.append(
                f"{label}: Spock outcome `{required_outcome}` never produced by any action in {reactivity_spock.path}"
            )

    base = reactivity_spock.models.get("live")
    if base is None:
        errors.append(f"{label}: missing base model `live` in {reactivity_spock.path}")
        return
    mutant_targets = {
        m.expect_target
        for m in reactivity_spock.models.values()
        if m.parent == "live" and m.expect_target is not None
    }
    for inv in base.invariants:
        if inv not in mutant_targets:
            errors.append(f"{label}: invariant `State::{inv}` has no mutant in {reactivity_spock.path}")

    for prop, count in live_bfs.violations.items():
        if count != 0:
            errors.append(f"{label}: `commit_reactivity::live` violated `{prop}` ({count} times)")
    for act_name in ("commit", "subscribe", "unsubscribe", "begin", "send", "disconnect"):
        if live_bfs.action_fires.get(act_name, 0) == 0:
            errors.append(f"{label}: action `{act_name}` never fired in `commit_reactivity::live` AST BFS")
    for required_outcome in required_outcomes:
        if required_outcome not in live_bfs.outcomes_seen:
            errors.append(
                f"{label}: outcome `{required_outcome}` unreachable in `commit_reactivity::live` AST BFS"
            )


RUST_CORES = (
    "crates/norn-kernel/src/pipeline_compose_core.rs",
    "crates/norn-kernel/src/action_commit/v2_replay_core.rs",
    "crates/norn-cell/src/timer_hold_core.rs",
    "crates/norn-cell/src/sight_core.rs",
)

SPOCK_SPECS = (
    "formal/spock/cell_commit_reactivity_composed.spock",
    "formal/spock/cell_write.spock",
    "formal/spock/commit_reactivity.spock",
    "formal/spock/hosted_timers.spock",
)


def load_repo_sources(root: Path = ROOT) -> tuple[dict[str, str], dict[str, str]]:
    rust_sources = {rel: (root / rel).read_text(encoding="utf-8") for rel in RUST_CORES}
    spock_sources = {rel: (root / rel).read_text(encoding="utf-8") for rel in SPOCK_SPECS}
    return rust_sources, spock_sources


def verify_correspondence(root: Path = ROOT) -> CorrespondenceReport:
    rust_sources, spock_sources = load_repo_sources(root)
    return verify_correspondence_sources(rust_sources, spock_sources)


def main() -> int:
    report = verify_correspondence(ROOT)
    for model_name, bfs in report.bfs_summaries.items():
        print(
            f"BFS {model_name}: states={bfs.states} transitions={bfs.transitions} "
            f"truncated={bfs.truncated} violations={bfs.violations} witnesses={bfs.witnesses}"
        )
    if not report.ok:
        for error in report.errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    for pair in report.checked_pairs:
        print(f"OK: {pair}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
