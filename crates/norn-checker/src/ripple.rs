use std::collections::{BTreeMap, BTreeSet};

use norn_datalog::graph::{Budget, Error as GraphError, Limit, upstream_explanations};
use norn_ir::access::{AccessCondition, PolicyRoot, SeparationOfDutiesDecl};
use norn_ir::entity_v2::property::PropertyType;
use norn_ir::v2::core::{CoreProgram, Op, RulePayloadV3};
use norn_ir::v2::goal::GoalIr;
use norn_ir::v2::view::{ViewIrV2, ViewValue};
use norn_ir::{
    ActionEffectProgram, ActionRoot, ArtifactEnvelope, ArtifactKind, ArtifactPayload, EntityRoot,
    Invariant, JsonValue, LabelCatalogRoot, LabelTarget, SettingRoot, SliceKey,
};
use serde_json::{Map, Value, json};

use crate::v2_ext::EXTENSION_KEY;
use crate::v2_ext::law_flow::canonical_declassify_rule;

pub const RIPPLE_FORMAT: &str = "norn-checker/ripple@1";

pub const DEFAULT_RIPPLE_BUDGET: Budget = Budget {
    max_nodes: 16_384,
    max_edges: 131_072,
    max_steps: 1_048_576,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RippleStatus {
    Exact,
    Unknown,
}

impl RippleStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ImpactKind {
    DirectChange,
    SpecializationAffected,
    WriterAffected,
    LawAffected,
    LifecycleAffected,
    PolicyAffected,
    ProjectionOrUiAffected,
    RemovedDependencyBroken,
}

impl ImpactKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectChange => "direct_change",
            Self::SpecializationAffected => "specialization_affected",
            Self::WriterAffected => "writer_affected",
            Self::LawAffected => "law_affected",
            Self::LifecycleAffected => "lifecycle_affected",
            Self::PolicyAffected => "policy_affected",
            Self::ProjectionOrUiAffected => "projection_or_ui_affected",
            Self::RemovedDependencyBroken => "removed_dependency_broken",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RippleEntry {
    pub artifact_id: String,
    pub kind: String,
    pub triggered_by: Vec<String>,
    pub via: Vec<String>,
    pub impact_kind: ImpactKind,
}

impl RippleEntry {
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        json!({
            "artifactId": self.artifact_id,
            "kind": self.kind,
            "triggeredBy": self.triggered_by,
            "via": self.via,
            "impactKind": self.impact_kind.as_str(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetRefusal {
    pub resource: String,
    pub limit: usize,
    pub detail: String,
}

impl BudgetRefusal {
    fn from_limit(limit_kind: Limit, limit: usize) -> Self {
        let resource = match limit_kind {
            Limit::Nodes => "nodes",
            Limit::Edges => "edges",
            Limit::Steps => "steps",
        };
        Self {
            resource: resource.to_owned(),
            limit,
            detail: format!("ripple graph {resource} budget ({limit}) exceeded"),
        }
    }

    #[must_use]
    pub fn to_json_value(&self) -> Value {
        json!({
            "resource": self.resource,
            "limit": self.limit,
            "detail": self.detail,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RippleReport {
    pub status: RippleStatus,
    pub roots: Vec<String>,
    pub ripples: Vec<RippleEntry>,
    pub budget_exceeded: Option<BudgetRefusal>,
    pub reason: Option<String>,
}

impl RippleReport {
    fn unknown_budget(roots: Vec<String>, refusal: BudgetRefusal) -> Self {
        let reason = refusal.detail.clone();
        Self {
            status: RippleStatus::Unknown,
            roots,
            ripples: Vec::new(),
            budget_exceeded: Some(refusal),
            reason: Some(reason),
        }
    }

    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("format".to_owned(), json!(RIPPLE_FORMAT));
        map.insert("status".to_owned(), json!(self.status.as_str()));
        map.insert("roots".to_owned(), json!(self.roots));
        map.insert(
            "ripples".to_owned(),
            Value::Array(
                self.ripples
                    .iter()
                    .map(RippleEntry::to_json_value)
                    .collect(),
            ),
        );
        if let Some(refusal) = &self.budget_exceeded {
            map.insert("budgetExceeded".to_owned(), refusal.to_json_value());
        }
        if let Some(reason) = &self.reason {
            map.insert("reason".to_owned(), json!(reason));
        }
        Value::Object(map)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Symbol {
    Artifact(String),
    Type(String),
    PropertyType(String),
    Marking(String),
    Action(String),
    Policy(String),
    View(String),
    Law(String),
    Rule(String),
    Setting(String),
    Connector(String),
    Goal(String),
    Widget(String),
    SourceSchema(String),
    Concept(String),
}

#[derive(Default)]
struct ArtifactSymbols {
    defines: BTreeSet<Symbol>,
    references: BTreeSet<Symbol>,
    inherits_types: BTreeSet<String>,
    lifecycle_subject_types: BTreeSet<String>,
}

enum ArtifactDigests {
    Exact(Vec<String>),
    Unreadable,
}

#[must_use]
pub fn diff_changed_artifact_ids(
    before: &[ArtifactEnvelope],
    after: &[ArtifactEnvelope],
) -> Vec<String> {
    let before_map = collect_artifact_digests(before);
    let after_map = collect_artifact_digests(after);
    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    all_ids.extend(before_map.keys().map(String::as_str));
    all_ids.extend(after_map.keys().map(String::as_str));

    let mut changed = Vec::new();
    for id in all_ids {
        let same = matches!(
            (before_map.get(id), after_map.get(id)),
            (Some(ArtifactDigests::Exact(lhs)), Some(ArtifactDigests::Exact(rhs))) if lhs == rhs
        );
        if !same {
            changed.push(id.to_owned());
        }
    }
    changed
}

fn collect_artifact_digests(artifacts: &[ArtifactEnvelope]) -> BTreeMap<String, ArtifactDigests> {
    let mut out: BTreeMap<String, ArtifactDigests> = BTreeMap::new();
    for artifact in artifacts {
        let digest = crate::obligations::exact_artifact_digest(artifact).ok();
        match out.get_mut(&artifact.artifact_id) {
            Some(ArtifactDigests::Exact(list)) => match digest {
                Some(hash) => list.push(hash),
                None => {
                    out.insert(artifact.artifact_id.clone(), ArtifactDigests::Unreadable);
                }
            },
            Some(ArtifactDigests::Unreadable) => {}
            None => {
                let entry = match digest {
                    Some(hash) => ArtifactDigests::Exact(vec![hash]),
                    None => ArtifactDigests::Unreadable,
                };
                out.insert(artifact.artifact_id.clone(), entry);
            }
        }
    }
    for entry in out.values_mut() {
        if let ArtifactDigests::Exact(list) = entry {
            list.sort();
        }
    }
    out
}

#[must_use]
pub fn compute_pack_ripple(
    before_artifacts: &[ArtifactEnvelope],
    after_artifacts: &[ArtifactEnvelope],
) -> RippleReport {
    compute_pack_ripple_with_budget(before_artifacts, after_artifacts, DEFAULT_RIPPLE_BUDGET)
}

#[must_use]
pub fn compute_pack_ripple_with_budget(
    before_artifacts: &[ArtifactEnvelope],
    after_artifacts: &[ArtifactEnvelope],
    budget: Budget,
) -> RippleReport {
    let changed = diff_changed_artifact_ids(before_artifacts, after_artifacts);
    compute_ripple_effects_with_budget(before_artifacts, after_artifacts, &changed, budget)
}

#[must_use]
pub fn compute_ripple_effects(
    before_artifacts: &[ArtifactEnvelope],
    after_artifacts: &[ArtifactEnvelope],
    changed_artifact_ids: &[String],
) -> RippleReport {
    compute_ripple_effects_with_budget(
        before_artifacts,
        after_artifacts,
        changed_artifact_ids,
        DEFAULT_RIPPLE_BUDGET,
    )
}

struct RippleGraph<'a> {
    kinds: BTreeMap<String, ArtifactKind>,
    nodes: Vec<&'a str>,
    edges: Vec<(&'a str, &'a str)>,
    broken_dependents: BTreeSet<String>,
    lifecycle_changed_roots: BTreeSet<String>,
    lifecycle_affected_types: BTreeSet<String>,
    lifecycle_subjects: BTreeMap<String, BTreeSet<String>>,
    explicit_deps: BTreeMap<String, BTreeSet<String>>,
}

#[must_use]
pub fn compute_ripple_effects_with_budget(
    before_artifacts: &[ArtifactEnvelope],
    after_artifacts: &[ArtifactEnvelope],
    changed_artifact_ids: &[String],
    budget: Budget,
) -> RippleReport {
    let before_ids: BTreeSet<&str> = before_artifacts
        .iter()
        .map(|a| a.artifact_id.as_str())
        .collect();
    let after_ids: BTreeSet<&str> = after_artifacts
        .iter()
        .map(|a| a.artifact_id.as_str())
        .collect();
    let removed: BTreeSet<String> = before_ids
        .difference(&after_ids)
        .map(|id| (*id).to_owned())
        .collect();

    let mut roots: BTreeSet<String> = changed_artifact_ids.iter().cloned().collect();
    roots.extend(removed.iter().cloned());
    let root_list: Vec<String> = roots.iter().cloned().collect();
    if root_list.is_empty() {
        return RippleReport {
            status: RippleStatus::Exact,
            roots: Vec::new(),
            ripples: Vec::new(),
            budget_exceeded: None,
            reason: None,
        };
    }

    let graph = build_ripple_graph(before_artifacts, after_artifacts, &removed, &roots);
    let root_refs: Vec<&str> = root_list.iter().map(String::as_str).collect();

    let explained = match upstream_explanations(&graph.nodes, &graph.edges, &root_refs, budget) {
        Ok(result) => result,
        Err(GraphError::BudgetExceeded(exceeded)) => {
            return RippleReport::unknown_budget(
                root_list,
                BudgetRefusal::from_limit(exceeded.resource, exceeded.limit),
            );
        }
        Err(_) => {
            return RippleReport {
                status: RippleStatus::Unknown,
                roots: root_list,
                ripples: Vec::new(),
                budget_exceeded: None,
                reason: Some("ripple graph query refused".to_owned()),
            };
        }
    };

    let ripples = classify_explained(explained, &roots, &graph);
    RippleReport {
        status: RippleStatus::Exact,
        roots: root_list,
        ripples,
        budget_exceeded: None,
        reason: None,
    }
}

#[derive(Default)]
struct GraphBuilder<'a> {
    kinds: BTreeMap<String, ArtifactKind>,
    node_set: BTreeSet<&'a str>,
    edge_set: BTreeSet<(&'a str, &'a str)>,
    broken_dependents: BTreeSet<String>,
    lifecycle_subjects: BTreeMap<String, BTreeSet<String>>,
    explicit_deps: BTreeMap<String, BTreeSet<String>>,
}

impl<'a> GraphBuilder<'a> {
    fn record_artifact(
        &mut self,
        artifact: &'a ArtifactEnvelope,
        symbols: &ArtifactSymbols,
        defs: &BTreeMap<Symbol, BTreeSet<&'a str>>,
    ) {
        let art_id = artifact.artifact_id.as_str();
        self.kinds
            .insert(artifact.artifact_id.clone(), artifact.kind());
        self.node_set.insert(art_id);
        if !symbols.lifecycle_subject_types.is_empty() {
            self.lifecycle_subjects
                .entry(artifact.artifact_id.clone())
                .or_default()
                .extend(symbols.lifecycle_subject_types.iter().cloned());
        }
        for dep in &artifact.dependencies {
            let dep_id = dep.artifact_id.as_str();
            self.node_set.insert(dep_id);
            if dep_id != art_id {
                self.edge_set.insert((art_id, dep_id));
                self.explicit_deps
                    .entry(artifact.artifact_id.clone())
                    .or_default()
                    .insert(dep_id.to_owned());
            }
        }
        for reference in &symbols.references {
            if let Some(providers) = defs.get(reference) {
                for &provider_id in providers {
                    self.node_set.insert(provider_id);
                    if provider_id != art_id {
                        self.edge_set.insert((art_id, provider_id));
                    }
                }
            }
        }
    }
}

fn build_ripple_graph<'a>(
    before_artifacts: &'a [ArtifactEnvelope],
    after_artifacts: &'a [ArtifactEnvelope],
    removed: &BTreeSet<String>,
    roots: &BTreeSet<String>,
) -> RippleGraph<'a> {
    let before_extracted: Vec<(&'a ArtifactEnvelope, ArtifactSymbols)> = before_artifacts
        .iter()
        .map(|artifact| (artifact, extract_artifact_symbols(artifact)))
        .collect();
    let after_extracted: Vec<(&'a ArtifactEnvelope, ArtifactSymbols)> = after_artifacts
        .iter()
        .map(|artifact| (artifact, extract_artifact_symbols(artifact)))
        .collect();

    let before_defs = index_definitions(&before_extracted);
    let after_defs = index_definitions(&after_extracted);
    let mut all_defs = before_defs.clone();
    for (symbol, providers) in &after_defs {
        all_defs
            .entry(symbol.clone())
            .or_default()
            .extend(providers.iter().copied());
    }

    let mut builder = GraphBuilder::default();
    for (artifact, symbols) in &before_extracted {
        builder.record_artifact(artifact, symbols, &before_defs);
    }
    for (artifact, symbols) in &after_extracted {
        builder.record_artifact(artifact, symbols, &all_defs);
        if artifact_has_broken_dependency(artifact, symbols, removed, &before_defs, &after_defs) {
            builder
                .broken_dependents
                .insert(artifact.artifact_id.clone());
        }
    }

    let lifecycle_changed_roots =
        detect_lifecycle_changed_roots(before_artifacts, after_artifacts, roots);
    let lifecycle_affected_types = compute_lifecycle_affected_types(
        &before_extracted,
        &after_extracted,
        &lifecycle_changed_roots,
    );

    RippleGraph {
        kinds: builder.kinds,
        nodes: builder.node_set.into_iter().collect(),
        edges: builder.edge_set.into_iter().collect(),
        broken_dependents: builder.broken_dependents,
        lifecycle_changed_roots,
        lifecycle_affected_types,
        lifecycle_subjects: builder.lifecycle_subjects,
        explicit_deps: builder.explicit_deps,
    }
}

fn index_definitions<'a>(
    extracted: &[(&'a ArtifactEnvelope, ArtifactSymbols)],
) -> BTreeMap<Symbol, BTreeSet<&'a str>> {
    let mut defs: BTreeMap<Symbol, BTreeSet<&'a str>> = BTreeMap::new();
    for (artifact, symbols) in extracted {
        let id = artifact.artifact_id.as_str();
        for symbol in &symbols.defines {
            defs.entry(symbol.clone()).or_default().insert(id);
        }
    }
    defs
}

fn artifact_has_broken_dependency(
    artifact: &ArtifactEnvelope,
    symbols: &ArtifactSymbols,
    removed: &BTreeSet<String>,
    before_defs: &BTreeMap<Symbol, BTreeSet<&str>>,
    after_defs: &BTreeMap<Symbol, BTreeSet<&str>>,
) -> bool {
    if artifact
        .dependencies
        .iter()
        .any(|dep| removed.contains(&dep.artifact_id))
    {
        return true;
    }
    symbols.references.iter().any(|reference| {
        !after_defs.contains_key(reference)
            && before_defs.get(reference).is_some_and(|providers| {
                !providers.is_empty() && providers.iter().all(|id| removed.contains(*id))
            })
    })
}

fn classify_explained(
    explained: norn_datalog::graph::UpstreamExplanations,
    roots: &BTreeSet<String>,
    graph: &RippleGraph<'_>,
) -> Vec<RippleEntry> {
    let mut ripples = Vec::with_capacity(explained.reached.len());
    for ((node, triggered_by), via) in explained
        .reached
        .into_iter()
        .zip(explained.triggered_by)
        .zip(explained.best_via)
    {
        let artifact_kind = graph.kinds.get(&node);
        let kind = artifact_kind
            .and_then(|k| serde_json::to_value(k).ok())
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".to_owned());
        let impact_kind = classify_impact(&node, artifact_kind, &triggered_by, roots, graph);
        ripples.push(RippleEntry {
            artifact_id: node,
            kind,
            triggered_by,
            via,
            impact_kind,
        });
    }
    ripples
}

fn classify_impact(
    node: &str,
    artifact_kind: Option<&ArtifactKind>,
    triggered_by: &[String],
    roots: &BTreeSet<String>,
    graph: &RippleGraph<'_>,
) -> ImpactKind {
    if roots.contains(node) {
        return ImpactKind::DirectChange;
    }
    if graph.broken_dependents.contains(node) {
        return ImpactKind::RemovedDependencyBroken;
    }
    if is_lifecycle_affected(node, artifact_kind, triggered_by, graph) {
        return ImpactKind::LifecycleAffected;
    }
    match artifact_kind {
        Some(
            ArtifactKind::Action
            | ArtifactKind::Rule
            | ArtifactKind::Connector
            | ArtifactKind::Mapping,
        ) => ImpactKind::WriterAffected,
        Some(ArtifactKind::Law) => ImpactKind::LawAffected,
        Some(ArtifactKind::Policy | ArtifactKind::Membership) => ImpactKind::PolicyAffected,
        Some(
            ArtifactKind::Derived
            | ArtifactKind::Widget
            | ArtifactKind::Labels
            | ArtifactKind::Model,
        ) => ImpactKind::ProjectionOrUiAffected,
        Some(
            ArtifactKind::Entity
            | ArtifactKind::Relation
            | ArtifactKind::Customization
            | ArtifactKind::Setting
            | ArtifactKind::BusinessPack
            | ArtifactKind::SourceSchema
            | ArtifactKind::DefinedConcept,
        )
        | None => ImpactKind::SpecializationAffected,
    }
}

fn is_lifecycle_affected(
    node: &str,
    artifact_kind: Option<&ArtifactKind>,
    triggered_by: &[String],
    graph: &RippleGraph<'_>,
) -> bool {
    if !triggered_by
        .iter()
        .any(|root| graph.lifecycle_changed_roots.contains(root))
    {
        return false;
    }
    let matches_kind = matches!(
        artifact_kind,
        Some(
            ArtifactKind::Action | ArtifactKind::Law | ArtifactKind::Derived | ArtifactKind::Entity
        )
    );
    if !matches_kind {
        return false;
    }
    let references_lifecycle_type = graph.lifecycle_subjects.get(node).is_some_and(|subjects| {
        subjects
            .iter()
            .any(|ty| graph.lifecycle_affected_types.contains(ty))
    });
    if references_lifecycle_type {
        return true;
    }
    matches!(
        artifact_kind,
        Some(ArtifactKind::Action | ArtifactKind::Law | ArtifactKind::Derived)
    ) && graph.explicit_deps.get(node).is_some_and(|deps| {
        deps.iter()
            .any(|dep| graph.lifecycle_changed_roots.contains(dep))
    })
}

fn detect_lifecycle_changed_roots(
    before_artifacts: &[ArtifactEnvelope],
    after_artifacts: &[ArtifactEnvelope],
    roots: &BTreeSet<String>,
) -> BTreeSet<String> {
    let before_lc = collect_lifecycle_snapshots(before_artifacts);
    let after_lc = collect_lifecycle_snapshots(after_artifacts);
    let mut changed = BTreeSet::new();
    for root in roots {
        let before = before_lc.get(root);
        let after = after_lc.get(root);
        if before != after && (before.is_some() || after.is_some()) {
            changed.insert(root.clone());
        }
    }
    changed
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum LifecycleSnapshot {
    Exact(Vec<u8>),
    Unreadable,
}

fn collect_lifecycle_snapshots(
    artifacts: &[ArtifactEnvelope],
) -> BTreeMap<String, Vec<LifecycleSnapshot>> {
    let mut out: BTreeMap<String, Vec<LifecycleSnapshot>> = BTreeMap::new();
    for artifact in artifacts {
        if let Some(snapshot) = lifecycle_snapshot(artifact) {
            out.entry(artifact.artifact_id.clone())
                .or_default()
                .push(snapshot);
        }
    }
    for snapshots in out.values_mut() {
        snapshots.sort();
    }
    out
}

fn encode_lifecycle_snapshot(doc: &Value) -> LifecycleSnapshot {
    norn_canonical::canonical_json_exact_of(doc)
        .map_or(LifecycleSnapshot::Unreadable, LifecycleSnapshot::Exact)
}

fn lifecycle_snapshot(artifact: &ArtifactEnvelope) -> Option<LifecycleSnapshot> {
    let ArtifactPayload::Entity(payload) = &artifact.payload else {
        return None;
    };
    let ext_lifecycle = payload
        .0
        .get("extensions")
        .and_then(JsonValue::as_object)
        .and_then(|ext| ext.get(EXTENSION_KEY))
        .and_then(JsonValue::as_object)
        .and_then(|v2| v2.get("object"))
        .and_then(JsonValue::as_object)
        .and_then(|obj| obj.get("lifecycle"));

    if let Ok(root) = crate::ir_json::decode_entity_root_serde(&payload.0) {
        match root {
            EntityRoot::V2(v2) => {
                if v2.object_type.lifecycles.is_empty() && ext_lifecycle.is_none() {
                    return None;
                }
                let enum_states = lifecycle_property_enum_states(
                    &v2.object_type.lifecycles,
                    v2.object_type
                        .properties
                        .iter()
                        .map(|prop| (prop.id.as_str(), &prop.property_type)),
                );
                let doc = json!({
                    "lifecycles": v2.object_type.lifecycles,
                    "enumStates": enum_states,
                    "extLifecycle": ext_lifecycle.map(crate::ir_json::value_to_serde),
                });
                return Some(encode_lifecycle_snapshot(&doc));
            }
            EntityRoot::V2Interface(iface) => {
                if iface.interface.lifecycles.is_empty() && ext_lifecycle.is_none() {
                    return None;
                }
                let enum_states = lifecycle_property_enum_states(
                    &iface.interface.lifecycles,
                    iface
                        .interface
                        .properties
                        .iter()
                        .map(|prop| (prop.id.as_str(), &prop.property_type)),
                );
                let doc = json!({
                    "lifecycles": iface.interface.lifecycles,
                    "enumStates": enum_states,
                    "extLifecycle": ext_lifecycle.map(crate::ir_json::value_to_serde),
                });
                return Some(encode_lifecycle_snapshot(&doc));
            }
            EntityRoot::V2Extension(_)
            | EntityRoot::V2PropertyTypes(_)
            | EntityRoot::V2Markings(_) => return None,
        }
    }

    let raw_lifecycles = payload
        .0
        .get("objectType")
        .or_else(|| payload.0.get("interface"))
        .and_then(JsonValue::as_object)
        .and_then(|obj| obj.get("lifecycles"))
        .filter(|val| val.as_array().is_some_and(|items| !items.is_empty()));
    if raw_lifecycles.is_none() && ext_lifecycle.is_none() {
        return None;
    }
    let doc = json!({
        "lifecycles": raw_lifecycles.map(crate::ir_json::value_to_serde),
        "extLifecycle": ext_lifecycle.map(crate::ir_json::value_to_serde),
    });
    Some(encode_lifecycle_snapshot(&doc))
}

fn lifecycle_property_enum_states<'a>(
    lifecycles: &[norn_ir::Lifecycle],
    properties: impl Iterator<Item = (&'a str, &'a PropertyType)>,
) -> BTreeMap<String, Vec<String>> {
    let lc_props: BTreeSet<&str> = lifecycles.iter().map(|lc| lc.property.as_str()).collect();
    let mut states = BTreeMap::new();
    for (id, prop_type) in properties {
        if lc_props.contains(id)
            && let PropertyType::Enum { values } = prop_type
        {
            states.insert(
                id.to_owned(),
                values.iter().map(|entry| entry.value.clone()).collect(),
            );
        }
    }
    states
}

fn compute_lifecycle_affected_types(
    before_extracted: &[(&ArtifactEnvelope, ArtifactSymbols)],
    after_extracted: &[(&ArtifactEnvelope, ArtifactSymbols)],
    lifecycle_changed_roots: &BTreeSet<String>,
) -> BTreeSet<String> {
    if lifecycle_changed_roots.is_empty() {
        return BTreeSet::new();
    }
    let mut affected = BTreeSet::new();
    let mut subtypes_by_parent: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (artifact, symbols) in before_extracted.iter().chain(after_extracted) {
        let defined_types: Vec<String> = symbols
            .defines
            .iter()
            .filter_map(|sym| match sym {
                Symbol::Type(name) => Some(name.clone()),
                Symbol::Artifact(_)
                | Symbol::PropertyType(_)
                | Symbol::Marking(_)
                | Symbol::Action(_)
                | Symbol::Policy(_)
                | Symbol::View(_)
                | Symbol::Law(_)
                | Symbol::Rule(_)
                | Symbol::Setting(_)
                | Symbol::Connector(_)
                | Symbol::Goal(_)
                | Symbol::Widget(_)
                | Symbol::SourceSchema(_)
                | Symbol::Concept(_) => None,
            })
            .collect();
        if lifecycle_changed_roots.contains(&artifact.artifact_id) {
            affected.extend(defined_types.iter().cloned());
        }
        for parent in &symbols.inherits_types {
            subtypes_by_parent
                .entry(parent.clone())
                .or_default()
                .extend(defined_types.iter().cloned());
        }
    }

    let mut queue: Vec<String> = affected.iter().cloned().collect();
    while let Some(ty) = queue.pop() {
        if let Some(children) = subtypes_by_parent.get(&ty) {
            for child in children {
                if affected.insert(child.clone()) {
                    queue.push(child.clone());
                }
            }
        }
    }
    affected
}

fn extract_artifact_symbols(artifact: &ArtifactEnvelope) -> ArtifactSymbols {
    let mut out = ArtifactSymbols::default();
    if !artifact.artifact_id.is_empty() {
        out.defines
            .insert(Symbol::Artifact(artifact.artifact_id.clone()));
    }
    let map = artifact.payload.as_object_map();
    match &artifact.payload {
        ArtifactPayload::Entity(_) => extract_entity_symbols(map, &mut out),
        ArtifactPayload::Action(_) => extract_action_symbols(map, &mut out),
        ArtifactPayload::Policy(_) => extract_policy_symbols(map, &mut out),
        ArtifactPayload::Law(_) => extract_law_symbols(map, &mut out),
        ArtifactPayload::Derived(_) => extract_derived_symbols(map, &mut out),
        ArtifactPayload::Rule(_) => extract_rule_artifact_symbols(map, &mut out),
        ArtifactPayload::BusinessPack(_) => extract_business_pack_symbols(map, &mut out),
        ArtifactPayload::Membership(_) => extract_membership_symbols(map, &mut out),
        ArtifactPayload::Labels(_) => extract_labels_symbols(map, &mut out),
        ArtifactPayload::Setting(_) => extract_setting_symbols(map, &mut out),
        ArtifactPayload::Connector(_) => extract_connector_symbols(artifact, map, &mut out),
        ArtifactPayload::Mapping(_) => extract_mapping_symbols(map, &mut out),
        ArtifactPayload::Relation(_) => extract_relation_symbols(map, &mut out),
        ArtifactPayload::Widget(_) => extract_widget_symbols(map, &mut out),
        ArtifactPayload::Model(_) => extract_model_symbols(map, &mut out),
        ArtifactPayload::SourceSchema(_) => extract_source_schema_symbols(artifact, map, &mut out),
        ArtifactPayload::DefinedConcept(_) => extract_concept_symbols(map, &mut out),
        ArtifactPayload::Customization(_) => extract_customization_symbols(map, &mut out),
    }
    extract_v2_extension_symbols(&artifact.kind(), map, &mut out);
    out
}

fn extract_entity_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Ok(root) = crate::ir_json::decode_entity_root_serde(map) {
        match root {
            EntityRoot::V2(v2) => extract_object_type_symbols(&v2.object_type, out),
            EntityRoot::V2Interface(iface) => extract_interface_symbols(&iface.interface, out),
            EntityRoot::V2Extension(ext) => {
                extract_object_type_extension_symbols(&ext.object_type_extension, out);
            }
            EntityRoot::V2PropertyTypes(catalog) => {
                for pt in &catalog.property_types {
                    out.defines.insert(Symbol::PropertyType(pt.name.0.clone()));
                    collect_property_type_refs(&pt.property_type, out);
                    for marking in &pt.markings {
                        out.references.insert(Symbol::Marking(marking.0.clone()));
                    }
                }
            }
            EntityRoot::V2Markings(catalog) => {
                for marking in &catalog.markings {
                    out.defines.insert(Symbol::Marking(marking.id.0.clone()));
                }
            }
        }
        return;
    }
    extract_entity_fallback_symbols(map, out);
}

fn extract_object_type_symbols(def: &norn_ir::ObjectTypeDef, out: &mut ArtifactSymbols) {
    out.defines.insert(Symbol::Type(def.name.0.clone()));
    if let Some(parent) = &def.extends {
        out.references.insert(Symbol::Type(parent.0.clone()));
        out.inherits_types.insert(parent.0.clone());
        out.lifecycle_subject_types.insert(parent.0.clone());
    }
    for iface in &def.implements {
        out.references.insert(Symbol::Type(iface.0.clone()));
        out.inherits_types.insert(iface.0.clone());
        out.lifecycle_subject_types.insert(iface.0.clone());
    }
    if let Some(concept) = &def.concept_id {
        out.references.insert(Symbol::Concept(concept.0.clone()));
    }
    for marking in &def.markings {
        out.references.insert(Symbol::Marking(marking.0.clone()));
    }
    for waiver in &def.distinct_from {
        out.references.insert(Symbol::Type(waiver.target.0.clone()));
    }
    for prop in &def.properties {
        collect_property_refs(prop, out);
    }
    for link in &def.links {
        out.references.insert(Symbol::Type(link.target.0.clone()));
        for prop in &link.properties {
            collect_property_refs(prop, out);
        }
    }
    for owned in &def.owned_collections {
        out.references
            .insert(Symbol::Type(owned.child_type.0.clone()));
    }
    for key in &def.identity {
        if let Some(policy) = key
            .rule
            .as_ref()
            .and_then(|rule| rule.match_policy.as_ref())
        {
            out.references.insert(Symbol::Policy(policy.0.clone()));
        }
    }
    for inv in &def.invariants {
        out.defines.insert(Symbol::Law(inv.id.0.clone()));
        out.defines.insert(Symbol::Law(Invariant::law_id(
            def.name.as_str(),
            inv.id.as_str(),
        )));
        extract_rule_v3_refs(&inv.rule, out, false);
    }
    for lc in &def.lifecycles {
        for transition in &lc.transitions {
            for guard in &transition.guards {
                extract_core_program_refs(guard, out);
            }
        }
    }
}

fn extract_interface_symbols(def: &norn_ir::InterfaceDef, out: &mut ArtifactSymbols) {
    out.defines.insert(Symbol::Type(def.name.0.clone()));
    for parent in &def.extends {
        out.references.insert(Symbol::Type(parent.0.clone()));
        out.inherits_types.insert(parent.0.clone());
        out.lifecycle_subject_types.insert(parent.0.clone());
    }
    for other in &def.disjoint_with {
        out.references.insert(Symbol::Type(other.0.clone()));
    }
    for marking in &def.markings {
        out.references.insert(Symbol::Marking(marking.0.clone()));
    }
    for prop in &def.properties {
        collect_property_type_refs(&prop.property_type, out);
        for marking in &prop.markings {
            out.references.insert(Symbol::Marking(marking.0.clone()));
        }
    }
    for link in &def.links {
        out.references.insert(Symbol::Type(link.target.0.clone()));
    }
    for inv in &def.invariants {
        out.defines.insert(Symbol::Law(inv.id.0.clone()));
        out.defines.insert(Symbol::Law(Invariant::law_id(
            def.name.as_str(),
            inv.id.as_str(),
        )));
        extract_rule_v3_refs(&inv.rule, out, false);
    }
    for lc in &def.lifecycles {
        for transition in &lc.transitions {
            for guard in &transition.guards {
                extract_core_program_refs(guard, out);
            }
        }
    }
}

fn extract_object_type_extension_symbols(
    ext: &norn_ir::ObjectTypeExtension,
    out: &mut ArtifactSymbols,
) {
    out.references.insert(Symbol::Type(ext.target.0.clone()));
    for prop in &ext.properties {
        collect_property_refs(prop, out);
    }
    for link in &ext.links {
        out.references.insert(Symbol::Type(link.target.0.clone()));
        for prop in &link.properties {
            collect_property_refs(prop, out);
        }
    }
}

fn extract_entity_fallback_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Some(obj) = map.get("objectType").and_then(JsonValue::as_object) {
        if let Some(name) = str_field(obj, "name") {
            out.defines.insert(Symbol::Type(name.to_owned()));
        }
        if let Some(parent) = str_field(obj, "extends") {
            out.references.insert(Symbol::Type(parent.to_owned()));
            out.inherits_types.insert(parent.to_owned());
            out.lifecycle_subject_types.insert(parent.to_owned());
        }
        for iface in str_array(obj.get("implements")) {
            out.references.insert(Symbol::Type(iface.to_owned()));
            out.inherits_types.insert(iface.to_owned());
            out.lifecycle_subject_types.insert(iface.to_owned());
        }
        for marking in str_array(obj.get("markings")) {
            out.references.insert(Symbol::Marking(marking.to_owned()));
        }
        for link in obj_array(obj.get("links")) {
            if let Some(target) = str_field(link, "target") {
                out.references.insert(Symbol::Type(target.to_owned()));
            }
        }
        for prop in obj_array(obj.get("properties")) {
            extract_json_property_refs(prop, out);
        }
    }
    if let Some(iface) = map.get("interface").and_then(JsonValue::as_object) {
        if let Some(name) = str_field(iface, "name") {
            out.defines.insert(Symbol::Type(name.to_owned()));
        }
        for parent in str_array(iface.get("extends")) {
            out.references.insert(Symbol::Type(parent.to_owned()));
            out.inherits_types.insert(parent.to_owned());
            out.lifecycle_subject_types.insert(parent.to_owned());
        }
        for marking in str_array(iface.get("markings")) {
            out.references.insert(Symbol::Marking(marking.to_owned()));
        }
        for link in obj_array(iface.get("links")) {
            if let Some(target) = str_field(link, "target") {
                out.references.insert(Symbol::Type(target.to_owned()));
            }
        }
        for prop in obj_array(iface.get("properties")) {
            extract_json_property_refs(prop, out);
        }
    }
    if let Some(ext) = map
        .get("objectTypeExtension")
        .and_then(JsonValue::as_object)
    {
        if let Some(target) = str_field(ext, "target") {
            out.references.insert(Symbol::Type(target.to_owned()));
        }
        for link in obj_array(ext.get("links")) {
            if let Some(target) = str_field(link, "target") {
                out.references.insert(Symbol::Type(target.to_owned()));
            }
        }
        for prop in obj_array(ext.get("properties")) {
            extract_json_property_refs(prop, out);
        }
    }
    for pt in obj_array(map.get("propertyTypes")) {
        if let Some(name) = str_field(pt, "name") {
            out.defines.insert(Symbol::PropertyType(name.to_owned()));
        }
        extract_json_property_refs(pt, out);
    }
    for marking in obj_array(map.get("markings")) {
        if let Some(id) = str_field(marking, "id") {
            out.defines.insert(Symbol::Marking(id.to_owned()));
        }
    }
}

fn extract_json_property_refs(prop: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    for marking in str_array(prop.get("markings")) {
        out.references.insert(Symbol::Marking(marking.to_owned()));
    }
    if let Some(ty) = prop.get("type").and_then(JsonValue::as_object) {
        extract_json_property_type_refs(ty, out);
    }
}

fn extract_json_property_type_refs(ty: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if str_field(ty, "kind") == Some("ref")
        && let Some(name) = str_field(ty, "name")
    {
        out.references.insert(Symbol::PropertyType(name.to_owned()));
    }
    for member in obj_array(ty.get("members")) {
        if let Some(member_ty) = member.get("type").and_then(JsonValue::as_object) {
            extract_json_property_type_refs(member_ty, out);
        }
    }
}

fn collect_property_refs(prop: &norn_ir::Property, out: &mut ArtifactSymbols) {
    collect_property_type_refs(&prop.property_type, out);
    for marking in &prop.markings {
        out.references.insert(Symbol::Marking(marking.0.clone()));
    }
    if let Some(computed) = &prop.computed {
        extract_core_program_refs(computed, out);
    }
}

fn collect_property_type_refs(prop_type: &PropertyType, out: &mut ArtifactSymbols) {
    match prop_type {
        PropertyType::Ref { name, .. } => {
            out.references.insert(Symbol::PropertyType(name.0.clone()));
        }
        PropertyType::Record { members } => {
            for member in members {
                collect_property_type_refs(&member.property_type, out);
            }
        }
        PropertyType::Text { .. }
        | PropertyType::Integer { .. }
        | PropertyType::Decimal { .. }
        | PropertyType::DecimalBinding { .. }
        | PropertyType::Boolean {}
        | PropertyType::Timestamp { .. }
        | PropertyType::Date {}
        | PropertyType::Duration {}
        | PropertyType::Enum { .. }
        | PropertyType::JsonExt { .. } => {}
    }
}

fn extract_action_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Ok(root) = crate::ir_json::decode_action_root_ir(map) {
        extract_typed_action_symbols(&root, out);
        return;
    }
    if let Some(id) = str_field(map, "actionId") {
        out.defines.insert(Symbol::Action(id.to_owned()));
    }
    for write in obj_array(map.get("writes")) {
        if let Some(kind) = str_field(write, "entityKind") {
            out.references.insert(Symbol::Type(kind.to_owned()));
            out.lifecycle_subject_types.insert(kind.to_owned());
        }
    }
    extract_slice_array_refs(map.get("slice"), out, true);
    if let Some(access) = map.get("access") {
        if let Some(id) = access.as_str() {
            out.references.insert(Symbol::Policy(id.to_owned()));
        } else if let Some(obj) = access.as_object()
            && let Some(id) = str_field(obj, "artifactId")
        {
            out.references.insert(Symbol::Artifact(id.to_owned()));
        }
    }
    if let Some(eff) = map.get("effectProgram").and_then(JsonValue::as_object) {
        if let Some(kind) = str_field(eff, "objectKind") {
            out.references.insert(Symbol::Type(kind.to_owned()));
            out.lifecycle_subject_types.insert(kind.to_owned());
        }
        if let Some(id) = str_field(eff, "entityArtifactId") {
            out.references.insert(Symbol::Artifact(id.to_owned()));
        }
    }
}

fn extract_typed_action_symbols(root: &ActionRoot, out: &mut ArtifactSymbols) {
    if !root.action_id.is_empty() {
        out.defines.insert(Symbol::Action(root.action_id.clone()));
    }
    for write in &root.writes {
        out.references
            .insert(Symbol::Type(write.entity_kind.clone()));
        out.lifecycle_subject_types
            .insert(write.entity_kind.clone());
    }
    for slice in &root.slice {
        extract_slice_decl_refs(slice, out, true);
    }
    for agg in &root.aggregates {
        out.references
            .insert(Symbol::Type(agg.object_type.0.clone()));
        out.lifecycle_subject_types
            .insert(agg.object_type.0.clone());
    }
    if let Some(effect) = &root.effect_program {
        let target = effect.target();
        out.references
            .insert(Symbol::Type(target.object_kind.to_owned()));
        out.lifecycle_subject_types
            .insert(target.object_kind.to_owned());
        out.references
            .insert(Symbol::Artifact(target.entity_artifact_id.to_owned()));
        if let ActionEffectProgram::MutateParentWithRows { collections, .. } = effect {
            for collection in collections {
                for pre in &collection.preconditions {
                    extract_core_program_refs(pre, out);
                }
                for derive in collection.derive.values() {
                    extract_core_program_refs(derive, out);
                }
            }
        }
    }
    for link in &root.create_links {
        out.references
            .insert(Symbol::Type(link.target_type.clone()));
        out.lifecycle_subject_types.insert(link.target_type.clone());
        if let Some(source) = &link.source {
            out.references
                .insert(Symbol::Type(source.object_type.clone()));
            out.lifecycle_subject_types
                .insert(source.object_type.clone());
        }
    }
    if let Some(rule) = &root.synchronous_rule {
        out.references
            .insert(Symbol::Artifact(rule.artifact_id.clone()));
    }
    if let Some(comp) = &root.compensation {
        out.references
            .insert(Symbol::Action(comp.action_id.clone()));
    }
    if let Some(access) = &root.access {
        out.references
            .insert(Symbol::Artifact(access.artifact_id.clone()));
    }
    for command in &root.commands {
        out.references
            .insert(Symbol::Connector(command.connector.clone()));
        if let Some(name) = &command.name {
            extract_core_program_refs(name, out);
        }
        for field in command.fields.values() {
            extract_core_program_refs(field, out);
        }
    }
    for pre in &root.preconditions {
        extract_core_program_refs(pre, out);
    }
    for derive in &root.derive {
        extract_core_program_refs(&derive.expression, out);
    }
}

fn extract_policy_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Ok(root) = crate::ir_json::decode_policy_root_ir(map) {
        match root {
            PolicyRoot::Access(access) => {
                if !access.policy_id.is_empty() {
                    out.defines.insert(Symbol::Policy(access.policy_id.clone()));
                }
                for rule in &access.rules {
                    record_policy_resource(&rule.resource_type.0, out);
                    for action in &rule.actions {
                        record_policy_action(action, out);
                    }
                    extract_access_conditions(&rule.all_of, out);
                }
                for generic in &access.generic_rules {
                    extract_access_conditions(&generic.all_of, out);
                }
                for sod in &access.separation_of_duties {
                    extract_sod_refs(sod, out);
                }
            }
            PolicyRoot::Obligations(obligations) => {
                if !obligations.policy_id.is_empty() {
                    out.defines.insert(Symbol::Policy(obligations.policy_id));
                }
            }
            PolicyRoot::Approval(approval) => {
                if !approval.policy_id.is_empty() {
                    out.defines.insert(Symbol::Policy(approval.policy_id));
                }
            }
        }
        return;
    }
    if let Some(id) = str_field(map, "policyId") {
        out.defines.insert(Symbol::Policy(id.to_owned()));
    }
    for rule in obj_array(map.get("rules")) {
        if let Some(res) = str_field(rule, "resourceType") {
            record_policy_resource(res, out);
        }
        for action in str_array(rule.get("actions")) {
            record_policy_action(action, out);
        }
        for cond in obj_array(rule.get("allOf")) {
            if let Some(marking) = cond.get("marking").and_then(JsonValue::as_object) {
                for m in str_array(marking.get("anyOf")) {
                    out.references.insert(Symbol::Marking(m.to_owned()));
                }
            }
        }
    }
}

fn record_policy_resource(resource_type: &str, out: &mut ArtifactSymbols) {
    if !resource_type.is_empty()
        && resource_type != norn_ir::access::MARKING_RESOURCE_TYPE
        && resource_type != norn_ir::access::AUDIT_RESOURCE
        && resource_type != norn_ir::access::REFUSAL_DETAIL_RESOURCE
    {
        out.references
            .insert(Symbol::Type(resource_type.to_owned()));
    }
}

fn record_policy_action(action: &str, out: &mut ArtifactSymbols) {
    if !action.is_empty() && action != "*" && !action.starts_with("norn.") {
        out.references.insert(Symbol::Action(action.to_owned()));
    }
}

fn extract_access_conditions(conditions: &[AccessCondition], out: &mut ArtifactSymbols) {
    for cond in conditions {
        match cond {
            AccessCondition::Marking(marking) => {
                for id in &marking.any_of {
                    out.references.insert(Symbol::Marking(id.0.clone()));
                }
            }
            AccessCondition::Role(_)
            | AccessCondition::Rel(_)
            | AccessCondition::Context(_)
            | AccessCondition::Resource(_)
            | AccessCondition::Entitlement(_) => {}
        }
    }
}

fn extract_sod_refs(sod: &SeparationOfDutiesDecl, out: &mut ArtifactSymbols) {
    match sod {
        SeparationOfDutiesDecl::IndependentActor {
            action,
            resource_type,
            ..
        }
        | SeparationOfDutiesDecl::EmergencyStop {
            action,
            resource_type,
            ..
        } => {
            record_policy_action(action, out);
            record_policy_resource(&resource_type.0, out);
        }
        SeparationOfDutiesDecl::PriorApproval {
            action,
            resource_type,
            approval_actions,
            approval_resource_type,
            ..
        } => {
            record_policy_action(action, out);
            record_policy_resource(&resource_type.0, out);
            for approval in approval_actions {
                record_policy_action(approval, out);
            }
            if let Some(approval_type) = approval_resource_type {
                record_policy_resource(&approval_type.0, out);
            }
        }
    }
}

fn extract_law_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    for key in ["id", "lawId", "ruleId"] {
        if let Some(id) = str_field(map, key) {
            out.defines.insert(Symbol::Law(id.to_owned()));
        }
    }
    for key in ["subject", "objectType"] {
        if let Some(ty) = str_field(map, key) {
            out.references.insert(Symbol::Type(ty.to_owned()));
            out.lifecycle_subject_types.insert(ty.to_owned());
        }
    }
    if let Some(scope) = map.get("scope").and_then(JsonValue::as_object) {
        for ty in str_array(scope.get("objectTypes")) {
            out.references.insert(Symbol::Type(ty.to_owned()));
            out.lifecycle_subject_types.insert(ty.to_owned());
        }
        if let Some(root) = scope.get("root").and_then(JsonValue::as_object)
            && let Some(id) = str_field(root, "id")
        {
            if str_field(root, "kind") == Some("action") {
                out.references.insert(Symbol::Action(id.to_owned()));
            } else {
                out.references.insert(Symbol::Type(id.to_owned()));
                out.lifecycle_subject_types.insert(id.to_owned());
            }
        }
    }
    for marking in str_array(map.get("markings")) {
        out.references.insert(Symbol::Marking(marking.to_owned()));
    }
    extract_slice_array_refs(map.get("slice"), out, true);
    if let Some(program) = map.get("program") {
        extract_json_core_program_refs(program, out);
    }
    if let Some(expr) = map
        .get("response")
        .and_then(JsonValue::as_object)
        .and_then(|resp| resp.get("expression"))
    {
        extract_json_core_program_refs(expr, out);
    }
}

fn extract_derived_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Some(value) = crate::ir_json::object_to_serde_finite(map)
        && let Ok(view) = serde_json::from_value::<ViewIrV2>(value)
    {
        extract_view_v2_symbols(&view, out);
        return;
    }
    for key in ["viewId", "derivedId", "id"] {
        if let Some(id) = str_field(map, key) {
            out.defines.insert(Symbol::View(id.to_owned()));
        }
    }
    for key in ["from", "objectType", "sourceObjectType", "entityKind"] {
        if let Some(ty) = str_field(map, key) {
            out.references.insert(Symbol::Type(ty.to_owned()));
            out.lifecycle_subject_types.insert(ty.to_owned());
        }
    }
    for key in ["sourceTypes", "objectTypes"] {
        for ty in str_array(map.get(key)) {
            out.references.insert(Symbol::Type(ty.to_owned()));
            out.lifecycle_subject_types.insert(ty.to_owned());
        }
    }
    for join in obj_array(map.get("joins")) {
        if let Some(target) = str_field(join, "target") {
            out.references.insert(Symbol::Type(target.to_owned()));
            out.lifecycle_subject_types.insert(target.to_owned());
        }
    }
    if let Some(access) = str_field(map, "access") {
        out.references.insert(Symbol::Policy(access.to_owned()));
    }
    for marking in str_array(map.get("markings")) {
        out.references.insert(Symbol::Marking(marking.to_owned()));
    }
    if let Some(filter) = map.get("filter") {
        extract_json_rule_v3_refs(filter, out, true);
    }
    for col in obj_array(map.get("select")) {
        if let Some(rule) = col
            .get("value")
            .and_then(JsonValue::as_object)
            .and_then(|val| val.get("rule"))
        {
            extract_json_rule_v3_refs(rule, out, true);
        }
    }
}

fn extract_view_v2_symbols(view: &ViewIrV2, out: &mut ArtifactSymbols) {
    if !view.view_id.is_empty() {
        out.defines.insert(Symbol::View(view.view_id.clone()));
    }
    out.references.insert(Symbol::Type(view.from.0.clone()));
    out.lifecycle_subject_types.insert(view.from.0.clone());
    for join in &view.joins {
        out.references.insert(Symbol::Type(join.target.0.clone()));
        out.lifecycle_subject_types.insert(join.target.0.clone());
    }
    if let Some(access) = &view.access {
        out.references.insert(Symbol::Policy(access.clone()));
    }
    if let Some(filter) = &view.filter {
        extract_rule_v3_refs(filter, out, true);
    }
    for col in &view.select {
        if let ViewValue::Computed { rule } = &col.value {
            extract_rule_v3_refs(rule, out, true);
        }
    }
}

fn extract_rule_artifact_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Some(id) = str_field(map, "ruleId") {
        out.defines.insert(Symbol::Rule(id.to_owned()));
    }
    extract_slice_array_refs(map.get("slice"), out, false);
    if let Some(program) = map.get("program") {
        extract_json_core_program_refs(program, out);
    }
}

fn extract_business_pack_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    for member in obj_array(map.get("artifacts")) {
        if let Some(id) = str_field(member, "artifactId") {
            out.references.insert(Symbol::Artifact(id.to_owned()));
        }
    }
    for instance in obj_array(map.get("instances")) {
        if let Some(pack) = instance.get("pack").and_then(JsonValue::as_object)
            && let Some(id) = str_field(pack, "artifactId")
        {
            out.references.insert(Symbol::Artifact(id.to_owned()));
        }
    }
}

fn extract_membership_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Ok(root) = crate::ir_json::decode_membership_root_ir(map) {
        out.references.insert(Symbol::Type(root.object_type.0));
        return;
    }
    if let Some(ty) = str_field(map, "objectType") {
        out.references.insert(Symbol::Type(ty.to_owned()));
    }
}

fn extract_labels_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    let Some(value) = crate::ir_json::object_to_serde_finite(map) else {
        return;
    };
    let Ok(root) = serde_json::from_value::<LabelCatalogRoot>(value) else {
        return;
    };
    for entry in &root.entries {
        match &entry.target {
            LabelTarget::ObjectType { object_type }
            | LabelTarget::Property { object_type, .. }
            | LabelTarget::EnumValue { object_type, .. } => {
                out.references.insert(Symbol::Type(object_type.clone()));
            }
            LabelTarget::Action { action_id } => {
                out.references.insert(Symbol::Action(action_id.clone()));
            }
            LabelTarget::Rule { rule_id } => {
                out.references.insert(Symbol::Rule(rule_id.clone()));
            }
            LabelTarget::Law { law_id } => {
                out.references.insert(Symbol::Law(law_id.clone()));
            }
            LabelTarget::Page { widget_id, .. } => {
                out.references.insert(Symbol::Widget(widget_id.clone()));
            }
            LabelTarget::UiString { .. } | LabelTarget::Refusal { .. } => {}
        }
    }
}

fn extract_setting_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Ok(root) = crate::ir_json::decode_setting_root_ir(map) {
        extract_typed_setting_symbols(&root, out);
        return;
    }
    if let Some(key) = str_field(map, "settingKey") {
        out.defines.insert(Symbol::Setting(key.to_owned()));
    }
    if let Some(sup) = map.get("supersedes").and_then(JsonValue::as_object)
        && let Some(id) = str_field(sup, "artifactId")
    {
        out.references.insert(Symbol::Artifact(id.to_owned()));
    }
}

fn extract_typed_setting_symbols(root: &SettingRoot, out: &mut ArtifactSymbols) {
    if !root.setting_key.is_empty() {
        out.defines
            .insert(Symbol::Setting(root.setting_key.clone()));
    }
    if let Some(sup) = &root.supersedes {
        out.references
            .insert(Symbol::Artifact(sup.artifact_id.clone()));
    }
}

fn extract_connector_symbols(
    artifact: &ArtifactEnvelope,
    map: &BTreeMap<String, JsonValue>,
    out: &mut ArtifactSymbols,
) {
    if !artifact.artifact_id.is_empty() {
        out.defines
            .insert(Symbol::Connector(artifact.artifact_id.clone()));
    }
    if !artifact.name.is_empty() {
        out.defines.insert(Symbol::Connector(artifact.name.clone()));
    }
    if let Some(id) = str_field(map, "connectorId") {
        out.defines.insert(Symbol::Connector(id.to_owned()));
    }
}

fn extract_mapping_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    for key in ["targetType", "objectType", "entityKind"] {
        if let Some(ty) = str_field(map, key) {
            out.references.insert(Symbol::Type(ty.to_owned()));
        }
    }
    if let Some(target) = map.get("target").and_then(JsonValue::as_object)
        && let Some(ty) = str_field(target, "objectType")
    {
        out.references.insert(Symbol::Type(ty.to_owned()));
    }
    for key in ["sourceSchema", "sourceSchemaId"] {
        if let Some(id) = str_field(map, key) {
            out.references.insert(Symbol::SourceSchema(id.to_owned()));
            out.references.insert(Symbol::Artifact(id.to_owned()));
        }
    }
    for marking in str_array(map.get("markings")) {
        out.references.insert(Symbol::Marking(marking.to_owned()));
    }
}

fn extract_relation_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    for key in ["from", "to", "sourceType", "targetType"] {
        if let Some(ty) = str_field(map, key) {
            out.references.insert(Symbol::Type(ty.to_owned()));
        }
    }
}

fn extract_widget_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    for key in ["widgetId", "id"] {
        if let Some(id) = str_field(map, key) {
            out.defines.insert(Symbol::Widget(id.to_owned()));
        }
    }
    if let Some(ty) = str_field(map, "objectType") {
        out.references.insert(Symbol::Type(ty.to_owned()));
    }
    for ty in str_array(map.get("objectTypes")) {
        out.references.insert(Symbol::Type(ty.to_owned()));
    }
    for action in str_array(map.get("actions")) {
        out.references.insert(Symbol::Action(action.to_owned()));
    }
    for view in str_array(map.get("views")) {
        out.references.insert(Symbol::View(view.to_owned()));
    }
    for key in ["access", "policy"] {
        if let Some(policy) = str_field(map, key) {
            out.references.insert(Symbol::Policy(policy.to_owned()));
        }
    }
}

fn extract_model_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Some(ty) = str_field(map, "objectType") {
        out.references.insert(Symbol::Type(ty.to_owned()));
    }
    for ty in str_array(map.get("objectTypes")) {
        out.references.insert(Symbol::Type(ty.to_owned()));
    }
    for view in str_array(map.get("views")) {
        out.references.insert(Symbol::View(view.to_owned()));
    }
    for goal in str_array(map.get("goals")) {
        out.references.insert(Symbol::Goal(goal.to_owned()));
    }
    for action in str_array(map.get("actions")) {
        out.references.insert(Symbol::Action(action.to_owned()));
    }
}

fn extract_source_schema_symbols(
    artifact: &ArtifactEnvelope,
    map: &BTreeMap<String, JsonValue>,
    out: &mut ArtifactSymbols,
) {
    if !artifact.name.is_empty() {
        out.defines
            .insert(Symbol::SourceSchema(artifact.name.clone()));
    }
    for key in ["schemaId", "id"] {
        if let Some(id) = str_field(map, key) {
            out.defines.insert(Symbol::SourceSchema(id.to_owned()));
        }
    }
}

fn extract_concept_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    for key in ["conceptId", "id", "name"] {
        if let Some(id) = str_field(map, key) {
            out.defines.insert(Symbol::Concept(id.to_owned()));
        }
    }
    for key in ["extends", "parent"] {
        if let Some(parent) = str_field(map, key) {
            out.references.insert(Symbol::Concept(parent.to_owned()));
        }
    }
    for ty in str_array(map.get("objectTypes")) {
        out.references.insert(Symbol::Type(ty.to_owned()));
    }
}

fn extract_customization_symbols(map: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    for key in ["target", "targetArtifactId"] {
        if let Some(id) = str_field(map, key) {
            out.references.insert(Symbol::Artifact(id.to_owned()));
        }
    }
    if let Some(ty) = str_field(map, "objectType") {
        out.references.insert(Symbol::Type(ty.to_owned()));
    }
}

fn extract_v2_extension_symbols(
    kind: &ArtifactKind,
    map: &BTreeMap<String, JsonValue>,
    out: &mut ArtifactSymbols,
) {
    let Some(ext) = map
        .get("extensions")
        .and_then(JsonValue::as_object)
        .and_then(|exts| exts.get(EXTENSION_KEY))
        .and_then(JsonValue::as_object)
    else {
        return;
    };
    if let Some(object) = ext.get("object").and_then(JsonValue::as_object) {
        extract_v2_ext_object(object, out);
    }
    if let Some(action) = ext.get("action").and_then(JsonValue::as_object) {
        extract_v2_ext_action(action, out);
    }
    if let Some(access) = ext.get("access").and_then(JsonValue::as_object) {
        extract_v2_ext_access(access, out);
    }
    for view_val in array_items(ext.get("views")) {
        extract_v2_ext_view(view_val, out);
    }
    for law_val in array_items(ext.get("laws")) {
        if let Some(obj) = law_val.as_object()
            && let Some(id) = str_field(obj, "ruleId")
        {
            out.defines.insert(Symbol::Law(id.to_owned()));
        }
        extract_json_rule_v3_refs(law_val, out, true);
    }
    for ledger in obj_array(ext.get("ledgers")) {
        if let Some(ty) = str_field(ledger, "objectType") {
            out.references.insert(Symbol::Type(ty.to_owned()));
            out.lifecycle_subject_types.insert(ty.to_owned());
        }
        if let Some(law) = ledger.get("law") {
            if let Some(obj) = law.as_object()
                && let Some(id) = str_field(obj, "ruleId")
            {
                out.defines.insert(Symbol::Law(id.to_owned()));
            }
            extract_json_rule_v3_refs(law, out, true);
        }
    }
    for goal_val in array_items(ext.get("goals")) {
        extract_v2_ext_goal(goal_val, out);
    }
    for setting in str_array(ext.get("settings")) {
        out.references.insert(Symbol::Setting(setting.to_owned()));
    }
    if *kind == ArtifactKind::Policy
        && let Some(domain) = ext.get("domain").and_then(JsonValue::as_object)
        && let Some(policy_id) = str_field(domain, "access")
    {
        out.references.insert(Symbol::Policy(policy_id.to_owned()));
    }
}

fn extract_v2_ext_object(object: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Some(name) = str_field(object, "name") {
        out.defines.insert(Symbol::Type(name.to_owned()));
    }
    if let Some(parent) = str_field(object, "extends") {
        out.references.insert(Symbol::Type(parent.to_owned()));
        out.inherits_types.insert(parent.to_owned());
        out.lifecycle_subject_types.insert(parent.to_owned());
    }
    for iface in str_array(object.get("implements")) {
        out.references.insert(Symbol::Type(iface.to_owned()));
        out.inherits_types.insert(iface.to_owned());
        out.lifecycle_subject_types.insert(iface.to_owned());
    }
    for marking in str_array(object.get("markings")) {
        out.references.insert(Symbol::Marking(marking.to_owned()));
    }
    if let Some(links) = object.get("links").and_then(JsonValue::as_object) {
        for link in links.values().filter_map(JsonValue::as_object) {
            if let Some(target) = str_field(link, "target") {
                out.references.insert(Symbol::Type(target.to_owned()));
            }
        }
    }
    if let Some(props) = object.get("properties").and_then(JsonValue::as_object) {
        for prop in props.values().filter_map(JsonValue::as_object) {
            for marking in str_array(prop.get("markings")) {
                out.references.insert(Symbol::Marking(marking.to_owned()));
            }
        }
    }
}

fn extract_v2_ext_action(action: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Some(contract) = action.get("contract").and_then(JsonValue::as_object) {
        if let Some(id) = str_field(contract, "actionId") {
            out.defines.insert(Symbol::Action(id.to_owned()));
        }
        for binding in obj_array(contract.get("bindings")) {
            if let Some(ty) = str_field(binding, "objectType") {
                out.references.insert(Symbol::Type(ty.to_owned()));
                out.lifecycle_subject_types.insert(ty.to_owned());
            }
        }
    }
    if let Some(policy) = str_field(action, "access") {
        out.references.insert(Symbol::Policy(policy.to_owned()));
    }
    extract_slice_array_refs(action.get("slice"), out, true);
    for write in obj_array(action.get("writes")) {
        if let Some(ty) = str_field(write, "objectType") {
            out.references.insert(Symbol::Type(ty.to_owned()));
            out.lifecycle_subject_types.insert(ty.to_owned());
        }
        if let Some(rule) = write.get("rule") {
            extract_json_rule_v3_refs(rule, out, true);
        }
    }
    for link_write in obj_array(action.get("linkWrites")) {
        for key in ["objectType", "targetType"] {
            if let Some(ty) = str_field(link_write, key) {
                out.references.insert(Symbol::Type(ty.to_owned()));
                out.lifecycle_subject_types.insert(ty.to_owned());
            }
        }
        for key in ["rule", "targetId", "when"] {
            if let Some(rule) = link_write.get(key) {
                extract_json_rule_v3_refs(rule, out, true);
            }
        }
    }
    for rows in obj_array(action.get("ownedRows")) {
        for key in ["childType", "objectType"] {
            if let Some(ty) = str_field(rows, key) {
                out.references.insert(Symbol::Type(ty.to_owned()));
                out.lifecycle_subject_types.insert(ty.to_owned());
            }
        }
        for val in rows.values() {
            extract_nested_json_rules(val, out, true);
        }
    }
    for pre in obj_array(action.get("preconditions")) {
        if let Some(rule) = pre.get("rule") {
            extract_json_rule_v3_refs(rule, out, true);
        }
        if let Some(payload) = pre.get("payload").and_then(JsonValue::as_object) {
            for rule in payload.values() {
                extract_json_rule_v3_refs(rule, out, true);
            }
        }
    }
    for transfer in obj_array(action.get("transfers")) {
        if let Some(amount) = transfer.get("amount") {
            extract_json_rule_v3_refs(amount, out, true);
        }
    }
    for marking in str_array(action.get("confidentialOutcome")) {
        out.references.insert(Symbol::Marking(marking.to_owned()));
    }
    for timer in obj_array(action.get("timers")) {
        if let Some(target_action) = str_field(timer, "action") {
            out.references
                .insert(Symbol::Action(target_action.to_owned()));
        }
    }
    for command in obj_array(action.get("commands")) {
        if let Some(connector) = str_field(command, "connector") {
            out.references
                .insert(Symbol::Connector(connector.to_owned()));
        }
        if let Some(fb) = command
            .get("functionBinding")
            .and_then(JsonValue::as_object)
            && let Some(recv) = str_field(fb, "receivingAction")
        {
            out.references.insert(Symbol::Action(recv.to_owned()));
        }
    }
}

fn extract_v2_ext_access(access: &BTreeMap<String, JsonValue>, out: &mut ArtifactSymbols) {
    if let Some(id) = str_field(access, "policyId") {
        out.defines.insert(Symbol::Policy(id.to_owned()));
    }
    for key in ["reveal", "declassify"] {
        if let Some(by_role) = access.get(key).and_then(JsonValue::as_object) {
            for markings in by_role.values() {
                for marking in str_array(Some(markings)) {
                    out.references.insert(Symbol::Marking(marking.to_owned()));
                }
            }
        }
    }
    if let Some(grants) = access.get("grants").and_then(JsonValue::as_object) {
        for actions in grants.values() {
            for action in str_array(Some(actions)) {
                record_policy_action(action, out);
            }
        }
    }
}

fn extract_v2_ext_view(view_val: &JsonValue, out: &mut ArtifactSymbols) {
    if let Some(value) = crate::ir_json::value_to_serde_finite(view_val)
        && let Ok(view) = serde_json::from_value::<ViewIrV2>(value)
    {
        extract_view_v2_symbols(&view, out);
        return;
    }
    if let Some(obj) = view_val.as_object() {
        extract_derived_symbols(obj, out);
    }
}

fn extract_v2_ext_goal(goal_val: &JsonValue, out: &mut ArtifactSymbols) {
    if let Some(value) = crate::ir_json::value_to_serde_finite(goal_val)
        && let Ok(goal) = serde_json::from_value::<GoalIr>(value)
    {
        if !goal.goal_id.is_empty() {
            out.defines.insert(Symbol::Goal(goal.goal_id.clone()));
        }
        if !goal.access.is_empty() {
            out.references.insert(Symbol::Policy(goal.access.clone()));
        }
        for constraint in &goal.constraints {
            out.references.insert(Symbol::Type(constraint.on.0.clone()));
            out.references.insert(Symbol::Law(constraint.law.clone()));
        }
        for objective in &goal.objectives {
            out.references.insert(Symbol::View(objective.view.clone()));
        }
        return;
    }
    if let Some(obj) = goal_val.as_object() {
        if let Some(id) = str_field(obj, "goalId") {
            out.defines.insert(Symbol::Goal(id.to_owned()));
        }
        if let Some(access) = str_field(obj, "access") {
            out.references.insert(Symbol::Policy(access.to_owned()));
        }
        for constraint in obj_array(obj.get("constraints")) {
            if let Some(ty) = str_field(constraint, "on") {
                out.references.insert(Symbol::Type(ty.to_owned()));
            }
            if let Some(law) = str_field(constraint, "law") {
                out.references.insert(Symbol::Law(law.to_owned()));
            }
        }
        for objective in obj_array(obj.get("objectives")) {
            if let Some(view) = str_field(objective, "view") {
                out.references.insert(Symbol::View(view.to_owned()));
            }
        }
    }
}

fn extract_slice_decl_refs(
    slice: &norn_ir::SliceDeclaration,
    out: &mut ArtifactSymbols,
    track_lifecycle: bool,
) {
    out.references
        .insert(Symbol::Type(slice.object_type.0.clone()));
    if track_lifecycle {
        out.lifecycle_subject_types
            .insert(slice.object_type.0.clone());
    }
    if let SliceKey::Parameter { setting_key, .. } = &slice.key
        && !setting_key.is_empty()
    {
        out.references.insert(Symbol::Setting(setting_key.clone()));
    }
}

fn extract_slice_array_refs(
    value: Option<&JsonValue>,
    out: &mut ArtifactSymbols,
    track_lifecycle: bool,
) {
    for entry in obj_array(value) {
        if let Some(ty) = str_field(entry, "objectType") {
            out.references.insert(Symbol::Type(ty.to_owned()));
            if track_lifecycle {
                out.lifecycle_subject_types.insert(ty.to_owned());
            }
        }
        if let Some(param) = entry
            .get("key")
            .and_then(JsonValue::as_object)
            .and_then(|key| key.get("parameter"))
            .and_then(JsonValue::as_object)
            && let Some(setting_key) = str_field(param, "settingKey")
        {
            out.references
                .insert(Symbol::Setting(setting_key.to_owned()));
        }
    }
}

fn extract_rule_v3_refs(rule: &RulePayloadV3, out: &mut ArtifactSymbols, track_lifecycle: bool) {
    for slice in &rule.slice {
        extract_slice_decl_refs(slice, out, track_lifecycle);
    }
    extract_core_program_refs(&rule.program, out);
}

fn extract_json_rule_v3_refs(value: &JsonValue, out: &mut ArtifactSymbols, track_lifecycle: bool) {
    if let Some(serde_val) = crate::ir_json::value_to_serde_finite(value)
        && let Ok(rule) = RulePayloadV3::decode(serde_val)
    {
        extract_rule_v3_refs(&rule, out, track_lifecycle);
        return;
    }
    if let Some(obj) = value.as_object() {
        extract_slice_array_refs(obj.get("slice"), out, track_lifecycle);
        if let Some(program) = obj.get("program") {
            extract_json_core_program_refs(program, out);
        }
    }
}

fn extract_nested_json_rules(value: &JsonValue, out: &mut ArtifactSymbols, track_lifecycle: bool) {
    match value {
        JsonValue::Object(obj) => {
            if obj.contains_key("program") && obj.contains_key("ruleId") {
                extract_json_rule_v3_refs(value, out, track_lifecycle);
                return;
            }
            for child in obj.values() {
                extract_nested_json_rules(child, out, track_lifecycle);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                extract_nested_json_rules(item, out, track_lifecycle);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) | JsonValue::String(_) => {}
    }
}

fn extract_json_core_program_refs(value: &JsonValue, out: &mut ArtifactSymbols) {
    if let Some(serde_val) = crate::ir_json::value_to_serde_finite(value)
        && let Ok(program) = serde_json::from_value::<CoreProgram>(serde_val)
    {
        extract_core_program_refs(&program, out);
    }
}

fn extract_core_program_refs(program: &CoreProgram, out: &mut ArtifactSymbols) {
    program.each_op(&mut |op| match op {
        Op::Declassify { rule, .. } => {
            if let Some((marking, _)) = canonical_declassify_rule(rule) {
                out.references.insert(Symbol::Marking(marking.to_owned()));
            }
        }
        Op::ReadSetting { key, .. } => {
            if !key.is_empty() {
                out.references.insert(Symbol::Setting(key.clone()));
            }
        }
        Op::Const { .. }
        | Op::Param { .. }
        | Op::Read { .. }
        | Op::Exists { .. }
        | Op::Un { .. }
        | Op::Bin { .. }
        | Op::Div { .. }
        | Op::DateAddMonths { .. }
        | Op::IntervalsOverlap { .. }
        | Op::StartsWith { .. }
        | Op::Take { .. }
        | Op::Tokens { .. }
        | Op::DaysBetween { .. }
        | Op::SecondsBetween { .. }
        | Op::AddDays { .. }
        | Op::AddSeconds { .. }
        | Op::ResolveLocalTimestamp { .. }
        | Op::ListConcat { .. }
        | Op::ScaledBinary { .. }
        | Op::ListQuery { .. }
        | Op::AgreeBy { .. }
        | Op::Tally { .. }
        | Op::If { .. }
        | Op::Match { .. }
        | Op::Fold { .. }
        | Op::Unwrap { .. }
        | Op::Record { .. }
        | Op::List { .. }
        | Op::Field { .. }
        | Op::Endorse { .. } => {}
    });
}

fn str_field<'a>(map: &'a BTreeMap<String, JsonValue>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(JsonValue::as_str)
        .filter(|value| !value.is_empty())
}

fn array_items(value: Option<&JsonValue>) -> &[JsonValue] {
    value.and_then(JsonValue::as_array).unwrap_or(&[])
}

fn str_array(value: Option<&JsonValue>) -> impl Iterator<Item = &str> {
    array_items(value)
        .iter()
        .filter_map(JsonValue::as_str)
        .filter(|item| !item.is_empty())
}

fn obj_array(value: Option<&JsonValue>) -> impl Iterator<Item = &BTreeMap<String, JsonValue>> {
    array_items(value).iter().filter_map(JsonValue::as_object)
}
