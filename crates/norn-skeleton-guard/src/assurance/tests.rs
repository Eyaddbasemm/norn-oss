use std::path::Path;

use super::{Contracts, Inventory, effects, evidence, proofs, report, surfaces};
use crate::production_ast::ModuleGraph;

const SPEC: &str = include_str!("../../../../verification/engine/contracts.toml");

fn parsed(text: &str) -> Result<syn::File, String> {
    syn::parse_file(text).map_err(|e| e.to_string())
}

#[test]
fn no_vacuous_dimension_or_circular_coverage() -> Result<(), String> {
    for invalid in [
        SPEC.replace("revoked =", "past ="),
        SPEC.replace("[profiles.hosted]", "[profiles.other]"),
        SPEC.replace("[layers.delivery]", "[layers.api]"),
        SPEC.replace("version = 1", "version = 2"),
        SPEC.replace("version = 1", "version = 1\nready = true"),
    ] {
        assert!(Contracts::parse(&invalid).is_err());
    }
    let mut contracts = Contracts::parse(SPEC)?;
    let source = contracts.layers.get_mut("source").ok_or("source")?;
    source.requires.insert("checker".to_owned());
    let action = contracts.features.get("action").ok_or("action")?;
    assert!(contracts.closure(action).is_err());
    Ok(())
}

#[test]
fn no_cross_product_with_an_incompatible_client() -> Result<(), String> {
    for (feature, profile) in [
        ("version", "browser"),
        ("browser-version", "native"),
        ("replica", "conformance"),
    ] {
        let mut contracts = Contracts::parse(SPEC)?;
        contracts.validate_features()?;
        contracts
            .features
            .get_mut(feature)
            .ok_or("missing feature")?
            .profiles
            .insert(profile.to_owned());
        assert!(contracts.validate_features().is_err());
    }
    Ok(())
}

const RETIRED_BASE_SOURCE: &str = r#"
impl Actor for SearchActor {
    fn create(&self) {}
}
fn health_routes(router: Router) -> Router {
    router
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
}
"#;

const INCIDENTAL_BASE_SOURCE: &str = r#"
fn notes() {
    let _ = ("/healthz", "/readyz", "SearchActor", "create");
}
"#;

const CFG_TEST_BASE_SOURCE: &str = r#"
#[cfg(test)]
mod tests {
    impl Actor for SearchActor {
        fn create(&self) {}
    }
    fn health_routes(router: Router) -> Router {
        router
            .route("/healthz", get(healthz))
            .route("/readyz", get(readyz))
    }
}
"#;

const UNRELATED_BASE_SOURCE: &str = "pub fn unrelated() {}\n";

fn fake_base_sources(path: &str) -> Option<Vec<(String, String)>> {
    match path {
        "crates/live/src/lib.rs"
        | "crates/deleted/src/lib.rs"
        | "crates/deleted/tests/test_only.rs" => {
            Some(vec![(path.to_owned(), RETIRED_BASE_SOURCE.to_owned())])
        }
        "crates/deleted/src/incidental.rs" => {
            Some(vec![(path.to_owned(), INCIDENTAL_BASE_SOURCE.to_owned())])
        }
        "crates/deleted/src/cfg_test_only.rs" => {
            Some(vec![(path.to_owned(), CFG_TEST_BASE_SOURCE.to_owned())])
        }
        "crates/deleted/src/unrelated.rs" => {
            Some(vec![(path.to_owned(), UNRELATED_BASE_SOURCE.to_owned())])
        }
        _ => None,
    }
}

#[test]
fn registration_and_implementation_cannot_disappear_together() -> Result<(), String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let old = Contracts::parse(SPEC)?;
    let mut changed = Contracts::parse(SPEC)?;
    let mut out = Vec::new();
    changed.features.remove("health").ok_or("health")?;
    let layer = changed.layers.get_mut("commit").ok_or("commit")?;
    assert!(layer.laws.remove("affine-consumption"));
    changed.regressions(&root, &old, |_| None, &mut out);
    assert_eq!(out.len(), 2);
    assert!(
        out.iter()
            .all(|finding| finding.rule == "assurance-regression")
    );
    Ok(())
}

fn retire_health_and_worker_entry(path: &str) -> Result<Contracts, String> {
    use super::contracts::Retirement;
    use std::collections::BTreeSet;

    let mut next = Contracts::parse(SPEC)?;
    next.features.remove("health").ok_or("health")?;
    assert!(
        next.features
            .get_mut("worker")
            .ok_or("worker")?
            .entries
            .remove("actor SearchActor.create")
    );
    let entry = Retirement {
        reason: "retired surface".to_owned(),
        removed_paths: BTreeSet::from([path.to_owned()]),
    };
    next.retired
        .features
        .insert("health".to_owned(), entry.clone());
    next.retired
        .entries
        .entry("worker".to_owned())
        .or_default()
        .insert("actor SearchActor.create".to_owned(), entry);
    Ok(next)
}

#[test]
fn retired_features_and_entries_require_base_paths_absent_on_disk() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = dir.path();
    let live_file = root.join("crates/live/src/lib.rs");
    std::fs::create_dir_all(live_file.parent().ok_or("parent")?).map_err(|e| e.to_string())?;
    std::fs::write(&live_file, "pub fn live() {}\n").map_err(|e| e.to_string())?;

    let old = Contracts::parse(SPEC)?;

    let mut unretired = Contracts::parse(SPEC)?;
    unretired.features.remove("health").ok_or("health")?;
    assert!(
        unretired
            .features
            .get_mut("worker")
            .ok_or("worker")?
            .entries
            .remove("actor SearchActor.create")
    );
    let mut out = Vec::new();
    unretired.regressions(root, &old, fake_base_sources, &mut out);
    assert_eq!(out.len(), 2);
    assert!(
        out.iter()
            .all(|finding| finding.rule == "assurance-regression")
    );

    for bad_path in [
        "crates/live/src/lib.rs",
        "../absent",
        "nope",
        "crates/deleted/src/unrelated.rs",
        "crates/deleted/src/incidental.rs",
        "crates/deleted/src/cfg_test_only.rs",
        "crates/deleted/tests/test_only.rs",
    ] {
        let rejected = retire_health_and_worker_entry(bad_path)?;
        if matches!(bad_path, "crates/live/src/lib.rs" | "../absent") {
            assert!(rejected.validate_retired(root).is_err());
        }
        let mut rejected_out = Vec::new();
        rejected.regressions(root, &old, fake_base_sources, &mut rejected_out);
        assert_eq!(rejected_out.len(), 2);
        assert!(
            rejected_out
                .iter()
                .all(|finding| finding.rule == "assurance-regression")
        );
    }

    let valid = retire_health_and_worker_entry("crates/deleted/src/lib.rs")?;
    valid.validate_retired(root)?;
    let mut valid_out = Vec::new();
    valid.regressions(root, &old, fake_base_sources, &mut valid_out);
    assert_eq!(valid_out, Vec::<crate::Violation>::new());
    Ok(())
}

#[test]
fn retired_surfaces_cannot_move_into_another_active_feature() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = dir.path();
    let old = Contracts::parse(SPEC)?;

    let health_entry = old
        .features
        .get("health")
        .ok_or("health")?
        .entries
        .iter()
        .next()
        .ok_or("health entry")?
        .clone();
    let mut moved_feature_entry = retire_health_and_worker_entry("crates/deleted/src/lib.rs")?;
    moved_feature_entry
        .features
        .get_mut("version")
        .ok_or("version")?
        .entries
        .insert(health_entry);
    let mut moved_feature_out = Vec::new();
    moved_feature_entry.regressions(root, &old, fake_base_sources, &mut moved_feature_out);
    assert_eq!(moved_feature_out.len(), 1);
    assert!(
        moved_feature_out
            .iter()
            .all(|finding| finding.rule == "assurance-regression")
    );

    let mut moved_entry = retire_health_and_worker_entry("crates/deleted/src/lib.rs")?;
    moved_entry
        .features
        .get_mut("agent-work")
        .ok_or("agent-work")?
        .entries
        .insert("actor SearchActor.create".to_owned());
    assert!(moved_entry.validate_retired(root).is_err());
    let mut moved_entry_out = Vec::new();
    moved_entry.regressions(root, &old, fake_base_sources, &mut moved_entry_out);
    assert_eq!(moved_entry_out.len(), 1);
    assert!(
        moved_entry_out
            .iter()
            .all(|finding| finding.rule == "assurance-regression")
    );
    Ok(())
}

#[test]
fn cli_retirement_requires_matching_production_command_hierarchy() -> Result<(), String> {
    use super::contracts::Retirement;
    use std::collections::BTreeSet;

    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = dir.path();
    let old = Contracts::parse(SPEC)?;
    let retire_cli = |entry: &str| -> Result<Contracts, String> {
        let mut next = Contracts::parse(SPEC)?;
        assert!(
            next.features
                .get_mut("authoring")
                .ok_or("authoring")?
                .entries
                .remove(entry)
        );
        next.retired
            .entries
            .entry("authoring".to_owned())
            .or_default()
            .insert(
                entry.to_owned(),
                Retirement {
                    reason: "retired command".to_owned(),
                    removed_paths: BTreeSet::from(["crates/norn-cli/src/retired.rs".to_owned()]),
                },
            );
        Ok(next)
    };
    let check = |entry: &str, source: &str| -> Result<Vec<crate::Violation>, String> {
        let retired = retire_cli(entry)?;
        let mut out = Vec::new();
        retired.regressions(
            root,
            &old,
            |path| Some(vec![(path.to_owned(), source.to_owned())]),
            &mut out,
        );
        Ok(out)
    };

    for bad_source in [
        "enum Command { #[cfg(test)] Add }",
        "enum PackCommand { Add }",
    ] {
        let findings = check("cli add", bad_source)?;
        assert_eq!(findings.len(), 1);
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule == "assurance-regression")
        );
    }
    assert_eq!(
        check("cli add", "enum Command { Add }")?,
        Vec::<crate::Violation>::new()
    );

    for bad_source in [
        "enum Command { Add }",
        "enum PackCommand { #[cfg(test)] Add }",
    ] {
        let findings = check("cli pack add", bad_source)?;
        assert_eq!(findings.len(), 1);
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule == "assurance-regression")
        );
    }
    assert_eq!(
        check("cli pack add", "enum PackCommand { Add }")?,
        Vec::<crate::Violation>::new()
    );
    Ok(())
}

#[test]
fn both_directions_of_the_surface_contract_are_required() -> Result<(), String> {
    let mut contracts = Contracts::parse(SPEC)?;
    let mut inventory = Inventory::default();
    for feature in contracts.features.values() {
        for entry in &feature.entries {
            inventory.entries.insert(entry.clone(), "fixture".into());
        }
    }
    let mut out = Vec::new();
    inventory.reconcile(&contracts, &mut out);
    assert_eq!(out, Vec::<crate::Violation>::new());
    inventory
        .entries
        .remove("sdk get_object")
        .ok_or("client operation")?;
    inventory.entries.insert(
        "GET /v1/objects/{type} PublicHealth Reads".into(),
        "fixture".into(),
    );
    contracts
        .features
        .get_mut("health")
        .ok_or("health")?
        .entries
        .insert("cli check".into());
    inventory.reconcile(&contracts, &mut out);
    for rule in ["unregistered-entry", "missing-entry", "duplicate-entry"] {
        assert!(out.iter().any(|finding| finding.rule == rule));
    }
    Ok(())
}

#[test]
fn only_current_generated_operations_enter_feature_contracts() -> Result<(), String> {
    let spec = Contracts::parse(SPEC)?;
    let promised: std::collections::BTreeSet<_> = spec
        .features
        .values()
        .flat_map(|f| f.entries.iter())
        .filter_map(|s| s.strip_prefix("sdk "))
        .collect();
    let (active, _) = surfaces::api(include_str!(
        "../../../../sdks/openapi/norn-api.openapi.json"
    ))?;
    let (archived, _) = surfaces::api(include_str!(
        "../../../../sdks/openapi/norn-api.legacy.openapi.json"
    ))?;
    assert_eq!(
        active,
        surfaces::client(include_str!(
            "../../../../packages/norn-sdk/src/generated/norn-api.ts"
        ))?
    );
    assert_eq!(
        archived,
        surfaces::client(include_str!(
            "../../../../packages/norn-sdk/src/legacy/generated/norn-api.ts"
        ))?
    );
    let generated: std::collections::BTreeSet<_> = active.values().map(String::as_str).collect();
    assert_eq!(promised, generated);
    assert!(promised.contains("query_decision"));
    assert!(archived.values().any(|id| id == "call_action"));
    assert!(!promised.contains("call_action"));
    Ok(())
}

#[test]
fn changed_client_method_or_operation_is_visible() -> Result<(), String> {
    let spec =
        r#"{"paths":{"/feature":{"post":{"operationId":"apply"},"x-norn-commits":["post"]}}}"#;
    let client =
        "export interface paths {\n  \"/feature\": {\n    post: operations[\"apply\"]\n  }\n}";
    let (api, commits) = surfaces::api(spec)?;
    assert_eq!(
        commits,
        std::collections::BTreeSet::from(["POST /feature".to_owned()])
    );
    assert!(surfaces::api(&spec.replace("[\"post\"]", "[\"get\"]")).is_err());
    assert_eq!(api, surfaces::client(client)?);
    for changed in [
        client.replace("post", "get"),
        client.replace("apply", "list"),
    ] {
        assert_ne!(api, surfaces::client(&changed)?);
    }
    assert!(surfaces::client(&client.replace("operations", "other")).is_err());
    assert!(surfaces::api(r#"{"paths":{}}"#).is_err());
    Ok(())
}

#[test]
fn exports_are_bound_to_actual_names_and_targets() -> Result<(), String> {
    let source = r#"#[cfg(feature="checker")] #[wasm_bindgen(js_name = evaluate)] pub fn run() {}"#;
    let mut inventory = Inventory::default();
    surfaces::wasm_file("wasm", "checker", &parsed(source)?, &mut inventory)?;
    assert!(inventory.entries.contains_key("checker evaluate"));
    for changed in [
        source.replace("checker", "other"),
        source.replace("pub fn", "fn"),
    ] {
        assert!(
            surfaces::wasm_file(
                "wasm",
                "checker",
                &parsed(&changed)?,
                &mut Inventory::default()
            )
            .is_err()
        );
    }
    let actors =
        parsed("impl Handler<Wake> for Store { fn run(&self) {} #[cfg(test)] fn fake() {} }")?;
    surfaces::actor_file("actors", &actors, &mut inventory)?;
    assert!(inventory.entries.contains_key("actor Store.run"));
    assert!(!inventory.entries.contains_key("actor Store.fake"));
    Ok(())
}

#[test]
fn effect_identity_and_module_reachability_survive_adversarial_moves() -> Result<(), String> {
    let path = Path::new("crates/runtime/src/store.rs");
    let first = effects(
        path,
        &parsed(
            "impl First { fn save(&self) { db.execute(sql); } } impl Second { fn save(&self) {} }",
        )?,
    );
    let moved = effects(
        path,
        &parsed(
            "impl First { fn save(&self) {} } impl Second { fn save(&self) { db.execute(sql); } }",
        )?,
    );
    assert_eq!(first[0].function, "First::save");
    assert_eq!(moved[0].function, "Second::save");
    assert_eq!(effects::new_calls(&first, &moved).len(), 1);

    let trait_source = parsed(
        r"trait Persist {
            fn save(&self) { db.execute(sql); crate::guards::allow(); }
            fn other(&self) { db.execute(other); crate::guards::allow(); }
        }",
    )?;
    let trait_default = effects(path, &trait_source);
    assert_eq!(trait_default[0].function, "Persist::save");
    assert!(super::mediation::site_calls_guard(
        &trait_source,
        "crate::guards::allow",
        "Persist::save",
        trait_default[0].line
    ));
    assert!(!super::mediation::site_calls_guard(
        &trait_source,
        "crate::guards::allow",
        "Persist::save",
        trait_default[1].line
    ));

    Ok(())
}

#[test]
fn activating_an_unchanged_subtree_rechecks_every_effect() -> Result<(), String> {
    use crate::ci::cache::{CACHE_SCHEMA_VERSION, FileScanSummary, Summaries, extract_mod_tree};
    use crate::ci::facts::FileFacts;
    use std::collections::BTreeMap;
    let root = Path::new("crates/runtime/src/lib.rs");
    let child = Path::new("crates/runtime/src/child.rs");
    let store = Path::new("crates/runtime/src/child/store.rs");
    let mut files = Summaries::new();
    for (path, code) in [
        (root, "mod child;"),
        (child, "mod store;"),
        (store, "fn persist() { db.execute(sql); }"),
    ] {
        let syntax = parsed(code)?;
        files.insert(
            path.to_owned(),
            FileScanSummary {
                schema: CACHE_SCHEMA_VERSION,
                mod_tree: extract_mod_tree(&syntax).map_err(|e| e.to_string())?,
                facts: FileFacts::scan(path, code, &syntax).map_err(|e| e.to_string())?,
            },
        );
    }
    let graph = ModuleGraph::new(&files);
    let current = graph.reachable_from_crates(&BTreeMap::new());
    assert!(current.contains(store));
    for declaration in ["#[cfg(test)] mod child;", "", "#[cfg(kani)] mod child;"] {
        let tree = extract_mod_tree(&parsed(declaration)?).map_err(|e| e.to_string())?;
        let edges = crate::ci::cache::resolve_module_declarations(root, &tree, true);
        let before = graph.reachable_from_crates(&BTreeMap::from([(root.to_owned(), Some(edges))]));
        assert!(current.difference(&before).any(|p| p == store));
        assert!(current.difference(&before).any(|p| p == child));
    }
    let before = graph.reachable_from_crates(&BTreeMap::from([(child.to_owned(), None)]));
    assert!(!before.contains(store));
    Ok(())
}

#[test]
fn local_trait_default_cannot_supply_a_guard_for_its_enclosing_function() -> Result<(), String> {
    let file = parsed(
        r"
        fn persist() {
            trait Other { fn save() { crate::guards::check(); } }
            db.execute(sql);
        }
    ",
    )?;
    assert!(!super::mediation::site_calls_guard(
        &file,
        "crate::guards::check",
        "persist",
        4
    ));
    assert!(super::mediation::site_calls_guard(
        &file,
        "crate::guards::check",
        "Other::save",
        3
    ));
    Ok(())
}

#[test]
fn production_parent_determines_if_an_unchanged_mediated_site_is_active() -> Result<(), String> {
    use crate::ci::cache::{CACHE_SCHEMA_VERSION, FileScanSummary, Summaries, extract_mod_tree};
    use crate::ci::facts::FileFacts;
    let key = "crates/runtime/src/store.rs::persist -> execute";
    for (declaration, active) in [("mod store;", true), ("#[cfg(test)] mod store;", false)] {
        let mut files = Summaries::new();
        for (path, code) in [
            ("crates/runtime/src/lib.rs", declaration),
            (
                "crates/runtime/src/store.rs",
                "fn persist() { db.execute(sql); }",
            ),
        ] {
            let syntax = parsed(code)?;
            let scan = FileScanSummary {
                schema: CACHE_SCHEMA_VERSION,
                mod_tree: extract_mod_tree(&syntax).map_err(|e| e.to_string())?,
                facts: FileFacts::scan(Path::new(path), code, &syntax)
                    .map_err(|e| e.to_string())?,
            };
            files.insert(path.into(), scan);
        }
        let graph = ModuleGraph::new(&files);
        assert!(
            graph
                .file(Path::new("crates/runtime/src/store.rs"))
                .is_some()
        );
        assert_eq!(super::effects::active_site(&graph, key), active);
    }
    Ok(())
}

#[test]
fn removed_mediation_fails_only_while_its_effect_remains() -> Result<(), String> {
    let old = Contracts::parse(SPEC)?;
    let mut current = Contracts::parse(SPEC)?;
    current
        .mediation
        .remove("crates/norn-cell/src/store.rs::HostStore::init_schema -> execute");
    let active = super::contracts::lost_mediations(&old, &current, |_| true);
    let gone = super::contracts::lost_mediations(&old, &current, |_| false);
    assert_eq!(active.len(), 1);
    assert_eq!(gone, Vec::<String>::new());
    Ok(())
}

#[test]
fn added_sink_including_aliased_and_repeated_calls_needs_mediation() -> Result<(), String> {
    let path = Path::new("crates/runtime/src/store.rs");
    let base = effects(path, &parsed("fn store() { db.execute(sql); }")?);
    let current = effects(
        path,
        &parsed(
            r"
        use std::fs::write as save;
        fn store() { db.execute(sql); db.execute(sql); save(path, data); }
        #[cfg(test)] fn fixture() { send(message); }
    ",
        )?,
    );
    let added = effects::new_calls(&base, &current);
    assert_eq!(added.len(), 2);
    assert!(added.iter().any(|effect| effect.kind == "filesystem"));
    assert!(added.iter().any(|effect| effect.kind == "database-write"));
    Ok(())
}

#[test]
fn exact_proof_scope_never_promotes_a_model_or_trace_to_a_journey() -> Result<(), String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let contracts = Contracts::parse(SPEC)?;
    let mut units = proofs::scopes(&root)?;
    contracts.validate(&root, &units)?;
    let removed = "crates/norn-kernel/src/action_commit/v2_claims_core.rs";
    let scope = units.remove(removed).ok_or("missing claims proof")?;
    assert!(contracts.validate(&root, &units).is_err());
    let mut run = proofs::Report {
        ok: true,
        key: "fixture".into(),
        material_schema: 1,
        tool_fingerprints: std::collections::BTreeMap::new(),
        unit_order: vec!["spock:traces".into()],
        elapsed_ms: 0,
        units: vec![proofs::UnitReport {
            id: "spock:traces".into(),
            key: "fixture".into(),
            outcome: proofs::Outcome::Proved,
            elapsed_ms: 0,
            failure: None,
        }],
    };
    assert_eq!(evidence(removed, &scope, Some(&run)).kind, "unknown");
    let trace = units.get("spock:traces").ok_or("trace")?;
    assert_eq!(evidence("spock:traces", trace, Some(&run)).kind, "sampled");
    let item = run.units.first_mut().ok_or("fixture")?;
    item.id = removed.to_owned();
    item.outcome = proofs::Outcome::Cached;
    assert_eq!(evidence(removed, &scope, Some(&run)).kind, "cached-verdict");
    units.insert(removed.into(), scope);
    let network = super::domains::Network::load(&root, &contracts, &units, None, &mut Vec::new())?;
    let review = super::Review {
        production_calls: std::collections::BTreeMap::new(),
        network,
        policy: super::policy::Policy::load(&root)?,
        requirements_sha256: super::policy::inputs(&root)?,
        contracts,
        surfaces: Inventory::default(),
        units,
        findings: Vec::new(),
    };
    let layers = review
        .contracts
        .features
        .iter()
        .map(|(id, f)| Ok((id.as_str(), review.contracts.closure(f)?)))
        .collect::<Result<_, String>>()?;
    let summaries = std::collections::BTreeMap::new();
    let graph = ModuleGraph::new(&summaries);
    let assessment = report(&review, &layers, &graph, super::binding(&root)?, Some(&run))?;
    assert!(!assessment.journeys.is_empty());
    assert!(
        assessment
            .journeys
            .iter()
            .all(|j| j.open_layers.contains("source")
                && !j.open_links.is_empty()
                && j.status == "unknown")
    );
    assert_eq!(assessment.release_composition, "not-implemented");
    assert!(!assessment.release_ready);
    Ok(())
}
