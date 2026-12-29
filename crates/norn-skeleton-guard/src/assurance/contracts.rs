use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::baseline_shrink::{base_blob, git};
use crate::production_ast::ModuleGraph;
use crate::{Violation, violation};

use super::{CONTRACTS, effects, surfaces};

type Names = BTreeSet<String>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    pub(super) host: String,
    pub(super) target: String,
    pub(super) assumptions: Names,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Feature {
    pub(super) role: String,
    pub(super) when: String,
    pub(super) success: String,
    pub(super) forbid: String,
    pub(super) profiles: Names,
    pub(super) layers: Names,
    pub(super) entries: Names,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Layer {
    pub(super) requires: Names,
    pub(super) laws: Names,
    pub(super) sources: Names,
    pub(super) units: Names,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) callers: BTreeMap<String, Names>,
    pub(super) gap: String,
}

#[derive(PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Mediation {
    pub(super) layer: String,
    pub(super) unit: String,
    pub(super) law: String,
    pub(super) guard: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Retirement {
    pub(super) reason: String,
    pub(super) removed_paths: Names,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Retired {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) features: BTreeMap<String, Retirement>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) entries: BTreeMap<String, BTreeMap<String, Retirement>>,
}

impl Retired {
    fn is_empty(&self) -> bool {
        self.features.is_empty() && self.entries.is_empty()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Contracts {
    version: u32,
    pub(super) profiles: BTreeMap<String, Profile>,
    pub(super) observers: BTreeMap<String, String>,
    pub(super) features: BTreeMap<String, Feature>,
    pub(super) layers: BTreeMap<String, Layer>,
    #[serde(default)]
    pub(super) mediation: BTreeMap<String, Mediation>,
    #[serde(default, skip_serializing_if = "Retired::is_empty")]
    pub(super) retired: Retired,
}

fn valid_strings(values: &[&str]) -> bool {
    values
        .iter()
        .all(|s| !s.trim().is_empty() && *s == s.trim())
}

fn valid_set(names: &Names) -> bool {
    !names.is_empty() && names.iter().all(|s| valid_strings(&[s]))
}

fn valid_normal_path(path: &str) -> bool {
    valid_strings(&[path])
        && Path::new(path)
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

fn path_absent(root: &Path, path: &str) -> bool {
    valid_normal_path(path)
        && matches!(
            root.join(path).symlink_metadata(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound
        )
}

fn retirement_valid(root: &Path, retirement: &Retirement) -> bool {
    valid_strings(&[&retirement.reason])
        && valid_set(&retirement.removed_paths)
        && retirement
            .removed_paths
            .iter()
            .all(|path| path_absent(root, path))
}

fn is_test_path(path: &str) -> bool {
    let p = Path::new(path);
    let has_tests_dir = p
        .components()
        .any(|c| matches!(c, Component::Normal(seg) if seg == "tests"));
    let stem_is_test = p
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|stem| {
            stem == "tests"
                || stem == "test"
                || stem.ends_with("_tests")
                || stem.ends_with("_test")
                || stem
                    .rsplit_once('.')
                    .is_some_and(|(_, tag)| matches!(tag, "test" | "spec"))
        });
    has_tests_dir || stem_is_test
}

fn str_lit(expr: &syn::Expr) -> Option<String> {
    if let syn::Expr::Lit(lit) = expr
        && let syn::Lit::Str(text) = &lit.lit
    {
        return Some(text.value());
    }
    None
}

fn pat_str_lit(pat: &syn::Pat) -> Option<String> {
    if let syn::Pat::Lit(lit) = pat
        && let syn::Lit::Str(text) = &lit.lit
    {
        return Some(text.value());
    }
    None
}

fn pat_matches_method_tail(pat: &syn::Pat, method: &str, tail: &str) -> bool {
    if let syn::Pat::Or(or_pat) = pat {
        return or_pat
            .cases
            .iter()
            .any(|case| pat_matches_method_tail(case, method, tail));
    }
    if let syn::Pat::Paren(paren) = pat {
        return pat_matches_method_tail(&paren.pat, method, tail);
    }
    if let syn::Pat::Reference(reference) = pat {
        return pat_matches_method_tail(&reference.pat, method, tail);
    }
    if let syn::Pat::Tuple(tuple) = pat
        && tuple.elems.len() == 2
        && let (Some(first), Some(second)) = (tuple.elems.first(), tuple.elems.last())
        && let (Some(m), Some(t)) = (pat_str_lit(first), pat_str_lit(second))
    {
        return m.eq_ignore_ascii_case(method) && t == tail;
    }
    false
}

struct PrefixedDispatch<'a> {
    prefix: &'a str,
    method: &'a str,
    tail: &'a str,
    has_prefix: bool,
    has_arm: bool,
}

impl<'ast> syn::visit::Visit<'ast> for PrefixedDispatch<'_> {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "strip_prefix"
            && call
                .args
                .first()
                .and_then(str_lit)
                .is_some_and(|arg| arg == self.prefix)
        {
            self.has_prefix = true;
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        if pat_matches_method_tail(&arm.pat, self.method, self.tail) {
            self.has_arm = true;
        }
        syn::visit::visit_arm(self, arm);
    }
}

fn prefixed_route_dispatched(file: &syn::File, method: &str, template: &str) -> bool {
    let Some((prefix, _)) = template.split_once('{') else {
        return false;
    };
    let Some((_, tail)) = template.rsplit_once('}') else {
        return false;
    };
    let tail = tail.trim_start_matches('/');
    if prefix.is_empty() || prefix == "/" || tail.is_empty() {
        return false;
    }
    let mut visitor = PrefixedDispatch {
        prefix,
        method,
        tail,
        has_prefix: false,
        has_arm: false,
    };
    syn::visit::Visit::visit_file(&mut visitor, file);
    visitor.has_prefix && visitor.has_arm
}

fn http_route_witnessed(file: &syn::File, source: &str, method: &str, template: &str) -> bool {
    let direct = crate::route_authz::summarize(source, file).is_ok_and(|dispatches| {
        dispatches.iter().any(|d| {
            d.method.as_deref() == Some(method)
                && crate::route_authz::template_matches(template, &d.path)
        })
    });
    direct || prefixed_route_dispatched(file, method, template)
}

fn kebab_str(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_uppercase() && !out.is_empty() {
            out.push('-');
        }
        out.push(ch.to_ascii_lowercase());
    }
    out
}

fn cli_witnessed(file: &syn::File, target: &str) -> bool {
    let parts: Vec<_> = target.split_whitespace().collect();
    let Some((leaf, parents)) = parts.split_last() else {
        return false;
    };
    let expected_prefix = (!parents.is_empty()).then(|| parents.join("-"));
    file.items.iter().any(|item| {
        let syn::Item::Enum(enm) = item else {
            return false;
        };
        if !crate::production_ast::production(&enm.attrs) {
            return false;
        }
        let ident = crate::production_ast::name(&enm.ident);
        let enum_matches = match expected_prefix.as_deref() {
            None => ident == "Command",
            Some(prefix) => ident
                .strip_suffix("Command")
                .is_some_and(|stem| !stem.is_empty() && kebab_str(stem) == prefix),
        };
        enum_matches
            && enm.variants.iter().any(|variant| {
                crate::production_ast::production(&variant.attrs)
                    && kebab_str(&crate::production_ast::name(&variant.ident)) == *leaf
            })
    })
}

fn mcp_witnessed(file: &syn::File, target: &str) -> bool {
    file.items.iter().any(|item| {
        if let syn::Item::Const(decl) = item
            && (decl.ident == "PLATFORM_TOOLS" || decl.ident == "TOOL_SPECS")
            && let syn::Expr::Reference(reference) = decl.expr.as_ref()
            && let syn::Expr::Array(entries) = reference.expr.as_ref()
        {
            entries.elems.iter().any(|entry| {
                if decl.ident == "PLATFORM_TOOLS" {
                    str_lit(entry).as_deref() == Some(target)
                } else if let syn::Expr::Struct(spec) = entry {
                    spec.fields.iter().any(|field| {
                        matches!(&field.member, syn::Member::Named(name) if name == "op")
                            && str_lit(&field.expr).as_deref() == Some(target)
                    })
                } else {
                    false
                }
            })
        } else {
            false
        }
    })
}

fn entry_witnessed_in_source(entry: &str, path: &str, source: &str) -> bool {
    if is_test_path(path) {
        return false;
    }
    if let Some(screen) = entry.strip_prefix("screen ") {
        return path == format!("{screen}.screen.ts");
    }
    if let Some(target) = entry.strip_prefix("sdk ") {
        let ext = Path::new(path).extension();
        if ext.is_some_and(|e| e.eq_ignore_ascii_case("json")) {
            return surfaces::api(source).is_ok_and(|(ops, _)| ops.values().any(|id| id == target));
        }
        if ext.is_some_and(|e| e.eq_ignore_ascii_case("ts")) {
            return surfaces::client(source).is_ok_and(|ops| ops.values().any(|id| id == target));
        }
        return false;
    }
    if !Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
    {
        return false;
    }
    let Ok(file) = super::production::production_source(source) else {
        return false;
    };
    match entry.split_once(' ') {
        Some(("actor", _)) => {
            let mut inventory = surfaces::Inventory::default();
            surfaces::actor_file(path, &file, &mut inventory).is_ok()
                && inventory.entries.contains_key(entry)
        }
        Some((prefix @ ("checker" | "replica"), _)) => {
            let mut inventory = surfaces::Inventory::default();
            surfaces::wasm_file(path, prefix, &file, &mut inventory).is_ok()
                && inventory.entries.contains_key(entry)
        }
        Some((
            method @ ("GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"),
            rest,
        )) => {
            let Some(template) = rest.split_whitespace().next() else {
                return false;
            };
            http_route_witnessed(&file, source, method, template)
        }
        Some(("cli", target)) => cli_witnessed(&file, target),
        Some(("mcp", target)) => mcp_witnessed(&file, target),
        Some(_) | None => false,
    }
}

fn should_load_base_file(rel: &str) -> bool {
    Path::new(rel).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("rs")
            || ext.eq_ignore_ascii_case("json")
            || ext.eq_ignore_ascii_case("ts")
    })
}

fn base_path_sources(root: &Path, commit: &str, path: &str) -> Option<Vec<(String, String)>> {
    if !valid_normal_path(path) {
        return None;
    }
    let spec = format!("{commit}:{path}");
    let kind = git(root, &["cat-file", "-t", &spec]).ok()?;
    match kind.trim() {
        "blob" => {
            let content = base_blob(root, commit, path).ok()??;
            Some(vec![(path.to_owned(), content)])
        }
        "tree" => {
            let listed = git(root, &["ls-tree", "-r", "--name-only", commit, "--", path]).ok()?;
            let mut files = Vec::new();
            for rel in listed.lines().filter(|line| !line.is_empty()) {
                if should_load_base_file(rel)
                    && let Ok(Some(content)) = base_blob(root, commit, rel)
                {
                    files.push((rel.to_owned(), content));
                } else {
                    files.push((rel.to_owned(), String::new()));
                }
            }
            (!files.is_empty()).then_some(files)
        }
        _ => None,
    }
}

fn retirement_valid_against_base<'a>(
    root: &Path,
    retirement: &Retirement,
    retired_entries: impl IntoIterator<Item = &'a str>,
    base_sources: &impl Fn(&str) -> Option<Vec<(String, String)>>,
) -> bool {
    if !retirement_valid(root, retirement) {
        return false;
    }
    let mut loaded = Vec::new();
    for path in &retirement.removed_paths {
        let Some(files) = base_sources(path) else {
            return false;
        };
        if files.is_empty() {
            return false;
        }
        loaded.extend(files);
    }
    let mut saw_entry = false;
    for entry in retired_entries {
        saw_entry = true;
        if !loaded
            .iter()
            .any(|(path, source)| entry_witnessed_in_source(entry, path, source))
        {
            return false;
        }
    }
    saw_entry
}

fn bad(msg: &str) -> String {
    format!("{CONTRACTS}: {msg}")
}

fn require(all: &[&str], present: impl Iterator<Item = impl AsRef<str>>) -> Result<(), String> {
    let mut missing = all.iter().copied().collect::<BTreeSet<_>>();
    for label in present {
        missing.remove(label.as_ref());
    }
    if !missing.is_empty() {
        return Err(bad(&format!("missing required dimensions {missing:?}")));
    }
    Ok(())
}

pub(super) fn lost_mediations(
    old: &Contracts,
    current: &Contracts,
    mut active: impl FnMut(&str) -> bool,
) -> Vec<String> {
    old.mediation
        .iter()
        .filter(|(key, previous)| current.mediation.get(*key) != Some(*previous) && active(key))
        .map(|(key, _)| key.clone())
        .collect()
}

fn supports(entry: &str, profile: &str) -> bool {
    if entry == "replica conformance" {
        return profile == "conformance";
    }
    match entry.split_once(' ').map(|(kind, _)| kind) {
        Some("cli" | "mcp") => profile == "native",
        Some("checker" | "replica" | "screen") => profile == "browser",
        Some("actor") => profile == "hosted",
        Some("sdk" | "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS") => {
            matches!(profile, "cell" | "hosted")
        }
        Some(_) | None => false,
    }
}

impl Contracts {
    pub(super) fn parse(text: &str) -> Result<Self, String> {
        let result: Self = toml::from_str(text).map_err(|e| bad(&e.to_string()))?;
        if result.version != 1 || result.features.is_empty() {
            return Err(bad("expected nonempty version 1 contracts"));
        }
        require(
            &["native", "cell", "hosted", "browser", "conformance"],
            result.profiles.keys(),
        )?;
        require(
            &["caller", "outsider", "revoked", "operator", "media", "peer"],
            result.observers.keys(),
        )?;
        require(
            &[
                "source",
                "checker",
                "execution",
                "authority",
                "commit",
                "durable",
                "external",
                "derived",
                "delivery",
                "ui",
                "simulation",
                "evolution",
            ],
            result.layers.keys(),
        )?;
        for (id, p) in &result.profiles {
            if !valid_strings(&[id, &p.host, &p.target]) || !valid_set(&p.assumptions) {
                return Err(bad(&format!("incomplete profile {id}")));
            }
        }
        for (id, label) in &result.observers {
            if !valid_strings(&[id, label]) {
                return Err(bad("unnamed observer"));
            }
        }
        Ok(result)
    }

    fn include(&self, id: &str, active: &mut Names, reached: &mut Names) -> Result<(), String> {
        if reached.contains(id) {
            return Ok(());
        }
        let layer = self
            .layers
            .get(id)
            .ok_or_else(|| bad(&format!("missing prerequisite {id}")))?;
        if !active.insert(id.to_owned()) {
            return Err(bad(&format!("cyclic proof dependencies at {id}")));
        }
        for name in &layer.requires {
            self.include(name, active, reached)?;
        }
        active.remove(id);
        reached.insert(id.to_owned());
        Ok(())
    }

    pub(super) fn closure(&self, f: &Feature) -> Result<Names, String> {
        let mut reached = Names::new();
        for entry in f.layers.iter().map(String::as_str).chain(["evolution"]) {
            self.include(entry, &mut Names::new(), &mut reached)?;
        }
        Ok(reached)
    }

    pub(super) fn validate_features(&self) -> Result<(), String> {
        let mut reached = Names::new();
        let mut hosts = BTreeSet::new();
        for (id, f) in &self.features {
            if !valid_strings(&[id, &f.role, &f.when, &f.success, &f.forbid])
                || !valid_set(&f.entries)
                || !valid_set(&f.profiles)
                || !valid_set(&f.layers)
            {
                return Err(bad(&format!("incomplete feature {id}")));
            }
            for entry in &f.entries {
                for profile in &f.profiles {
                    if !supports(entry, profile) {
                        return Err(bad(&format!("{id}: unsupported {entry} on {profile}")));
                    }
                }
            }
            hosts.extend(f.profiles.iter());
            reached.extend(self.closure(f)?);
        }
        if !hosts.into_iter().eq(self.profiles.keys()) || !reached.iter().eq(self.layers.keys()) {
            return Err(bad("unknown or unused profile or layer"));
        }
        Ok(())
    }

    fn has_active_entry(&self, entry: &str) -> bool {
        self.features
            .values()
            .any(|feature| feature.entries.contains(entry))
    }

    pub(super) fn validate_retired(&self, root: &Path) -> Result<(), String> {
        for (id, retirement) in &self.retired.features {
            if !valid_strings(&[id]) || self.features.contains_key(id) {
                return Err(bad(&format!("invalid retired feature {id}")));
            }
            if !retirement_valid(root, retirement) {
                return Err(bad(&format!(
                    "retired feature {id} has invalid reason or path still present on disk"
                )));
            }
        }
        for (feature_id, entries) in &self.retired.entries {
            if !self.features.contains_key(feature_id) {
                return Err(bad(&format!(
                    "retired entries reference unknown or retired feature {feature_id}"
                )));
            }
            if entries.is_empty() {
                return Err(bad(&format!("empty retired entries for {feature_id}")));
            }
            for (entry, retirement) in entries {
                if !valid_strings(&[entry]) || self.has_active_entry(entry) {
                    return Err(bad(&format!(
                        "invalid retired entry {entry} for {feature_id}"
                    )));
                }
                if !retirement_valid(root, retirement) {
                    return Err(bad(&format!(
                        "retired entry {entry} for {feature_id} has invalid reason or path still present on disk"
                    )));
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate(
        &self,
        root: &Path,
        units: &BTreeMap<String, crate::proofs::Scope>,
    ) -> Result<(), String> {
        self.validate_features()?;
        self.validate_retired(root)?;
        let mut used = BTreeSet::new();
        for (id, l) in &self.layers {
            if !valid_strings(&[id, &l.gap]) || !valid_set(&l.laws) || !valid_set(&l.sources) {
                return Err(bad(&format!("incomplete layer {id}")));
            }
            for path in &l.sources {
                if !Path::new(path)
                    .components()
                    .all(|component| matches!(component, Component::Normal(_)))
                    || !root.join(path).is_file()
                {
                    return Err(bad(&format!("{id}: missing or invalid source {path}")));
                }
            }
            used.extend(l.units.iter());
        }
        if !used.iter().copied().eq(units.keys()) {
            let actual: BTreeSet<_> = units.keys().collect();
            let delta: Vec<_> = used.symmetric_difference(&actual).collect();
            return Err(bad(&format!("unbound or unknown proof units {delta:?}")));
        }
        Ok(())
    }

    pub(super) fn regressions(
        &self,
        root: &Path,
        old: &Self,
        base_sources: impl Fn(&str) -> Option<Vec<(String, String)>>,
        out: &mut Vec<Violation>,
    ) {
        let mut reject = |id: &str| {
            out.push(violation(
                "assurance-regression",
                bad(&format!("removed or weakened {id}")),
            ));
        };
        for (id, layer) in &old.layers {
            if !self.layers.get(id).is_some_and(|new| {
                layer.requires.is_subset(&new.requires)
                    && layer.laws.is_subset(&new.laws)
                    && layer.units.iter().all(|unit| {
                        new.units.contains(unit)
                            || crate::soundness_guards::retired_duplicate_replacement(unit)
                                .is_some_and(|canonical| new.units.contains(canonical))
                    })
                    && layer.callers.iter().all(|(binding, sites)| {
                        new.callers.get(binding).is_some_and(|updated| {
                            updated.len() >= sites.len()
                                && sites.iter().all(|old| {
                                    updated.contains(old)
                                        || old
                                            .split_once("::")
                                            .is_some_and(|(path, _)| !new.sources.contains(path))
                                })
                        })
                    })
            }) {
                reject(id);
            }
        }
        for (id, feature) in &old.features {
            if let Some(new) = self.features.get(id) {
                let retired_entries = self.retired.entries.get(id);
                let entries_covered = feature.entries.iter().all(|entry| {
                    new.entries.contains(entry)
                        || (!self.has_active_entry(entry)
                            && retired_entries
                                .and_then(|entries| entries.get(entry))
                                .is_some_and(|retirement| {
                                    retirement_valid_against_base(
                                        root,
                                        retirement,
                                        std::iter::once(entry.as_str()),
                                        &base_sources,
                                    )
                                }))
                });
                if !(entries_covered
                    && feature.layers.is_subset(&new.layers)
                    && feature.profiles.is_subset(&new.profiles)
                    && feature.role == new.role
                    && feature.when == new.when
                    && feature.success == new.success
                    && feature.forbid == new.forbid)
                {
                    reject(id);
                }
            } else {
                let none_live = feature
                    .entries
                    .iter()
                    .all(|entry| !self.has_active_entry(entry));
                if !(none_live
                    && self.retired.features.get(id).is_some_and(|retirement| {
                        retirement_valid_against_base(
                            root,
                            retirement,
                            feature.entries.iter().map(String::as_str),
                            &base_sources,
                        )
                    }))
                {
                    reject(id);
                }
            }
        }
        for (id, desc) in &old.observers {
            if self.observers.get(id) != Some(desc) {
                reject(id);
            }
        }
        for (id, p) in &old.profiles {
            if !self.profiles.get(id).is_some_and(|new| {
                p.host == new.host && p.target == new.target && p.assumptions == new.assumptions
            }) {
                reject(id);
            }
        }
    }

    pub(super) fn compare(
        &self,
        root: &Path,
        base: &str,
        graph: &ModuleGraph<'_>,
        inventory: &surfaces::Inventory,
        findings: &mut Vec<Violation>,
    ) -> Result<String, String> {
        let rev = format!("{base}^{{commit}}");
        let commit = git(root, &["rev-parse", "--verify", "--end-of-options", &rev])?;
        let commit = commit.trim_end();
        if let Some(raw) = base_blob(root, commit, CONTRACTS)? {
            let old = Self::parse(&raw)?;
            self.regressions(
                root,
                &old,
                |path| base_path_sources(root, commit, path),
                findings,
            );
            for key in lost_mediations(&old, self, |key| effects::active_site(graph, key)) {
                findings.push(violation(
                    "assurance-regression",
                    bad(&format!("removed or reassigned mediation binding {key}")),
                ));
            }
        }
        if let Some(raw) = base_blob(root, commit, surfaces::OPENAPI)? {
            let (old, writes) = surfaces::api(&raw)?;
            for (route, operation) in &old {
                if inventory.client.get(route) != Some(operation)
                    || inventory.committing_operations.contains(route) != writes.contains(route)
                {
                    findings.push(violation(
                        "lost-client-operation",
                        format!("{}: {operation} {route}", surfaces::OPENAPI),
                    ));
                }
            }
            for key in inventory
                .client_only
                .iter()
                .filter(|key| !old.contains_key(*key))
            {
                findings.push(violation(
                    "unsupported-client-operation",
                    format!("{}: {key}", surfaces::OPENAPI),
                ));
            }
        }
        if let Some(raw) = base_blob(root, commit, surfaces::LEGACY_API)? {
            let (old, writes) = surfaces::api(&raw)
                .map_err(|e| e.replace(surfaces::OPENAPI, surfaces::LEGACY_API))?;
            if inventory.legacy_client != old || inventory.legacy_committing_operations != writes {
                findings.push(violation(
                    "legacy-client-drift",
                    format!(
                        "{}: archived operations or commit semantics changed",
                        surfaces::LEGACY_API
                    ),
                ));
            }
        }
        effects::compare(root, commit, graph, self, findings)?;
        Ok(commit.to_owned())
    }
}
