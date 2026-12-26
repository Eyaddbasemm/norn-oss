use std::collections::{BTreeMap, BTreeSet};

use norn_ir::{InterfaceName, ObjectTypeDef};
use serde_json::{Value, json};

use super::Ancestry;

const MIN_COLLAPSED: usize = 3;
const MIN_REASON_CHARACTERS: usize = 20;
const FOUNDATION_PREFIX: &str = "core.";
const GENERIC_WORDS: [&str; 64] = [
    "a",
    "an",
    "and",
    "another",
    "are",
    "as",
    "because",
    "both",
    "by",
    "class",
    "completely",
    "concept",
    "concepts",
    "custom",
    "definition",
    "different",
    "differently",
    "distinct",
    "domain",
    "entirely",
    "entities",
    "entity",
    "for",
    "from",
    "has",
    "have",
    "in",
    "intentional",
    "intentionally",
    "is",
    "it",
    "its",
    "kind",
    "model",
    "models",
    "new",
    "not",
    "object",
    "objects",
    "of",
    "on",
    "or",
    "other",
    "our",
    "own",
    "purpose",
    "purposes",
    "reason",
    "record",
    "records",
    "same",
    "separate",
    "separately",
    "special",
    "specific",
    "that",
    "the",
    "they",
    "this",
    "to",
    "type",
    "types",
    "unique",
    "very",
];

struct Candidate {
    artifact_id: String,
    anchor: Option<InterfaceName>,
    shape: BTreeSet<String>,
}

#[derive(Default)]
pub(super) struct Lint {
    domains: BTreeMap<String, Vec<Candidate>>,
    waivers: BTreeMap<(String, usize), Value>,
}

pub(super) fn is_informative(reason: &str) -> bool {
    reason.chars().filter(|c| !c.is_whitespace()).count() >= MIN_REASON_CHARACTERS
        && reason
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .any(|word| !GENERIC_WORDS.contains(&word.to_lowercase().as_str()))
}

impl Lint {
    pub(super) fn observe(&mut self, artifact_id: &str, object: &ObjectTypeDef) {
        let name = object.name.as_str();
        for (index, waiver) in object.distinct_from.iter().enumerate() {
            if is_informative(&waiver.reason) {
                continue;
            }
            let target = waiver.target.as_str();
            self.waivers.insert(
                (artifact_id.to_owned(), index),
                json!({
                    "severity": "warning",
                    "code": "anchoring.domain.thin_waiver",
                    "artifactId": artifact_id,
                    "pointer": format!("/payload/objectType/distinctFrom/{index}/reason"),
                    "message": format!("object type {name} claims to be distinct from {target} without naming a concrete difference"),
                }),
            );
        }
        let anchor = match (object.implements.as_slice(), &object.extends) {
            ([only], None) => Some(only.clone()),
            _ => None,
        };
        let properties = object.properties.iter().map(|item| item.id.as_str());
        let links = object.links.iter().map(|item| item.id.as_str());
        let mut shape: BTreeSet<_> = properties.chain(links).map(str::to_owned).collect();
        shape.extend(
            object
                .lifecycles
                .iter()
                .map(|lifecycle| json!(lifecycle).to_string()),
        );
        let domain = name.rsplit_once('.').map_or(name, |(domain, _)| domain);
        self.domains
            .entry(domain.to_owned())
            .or_default()
            .push(Candidate {
                artifact_id: artifact_id.to_owned(),
                anchor,
                shape,
            });
    }

    pub(super) fn report(self, ancestry: &Ancestry) -> Value {
        let mut findings = Vec::new();
        for (domain, objects) in &self.domains {
            let mut anchors = BTreeMap::<&str, Vec<&Candidate>>::new();
            for object in objects {
                if let Some(anchor) = &object.anchor
                    && is_foundation_root(ancestry, anchor.as_str())
                {
                    anchors.entry(anchor.as_str()).or_default().push(object);
                }
            }
            findings.extend(
                anchors
                    .into_iter()
                    .filter_map(|(anchor, rows)| collapse(domain, anchor, &rows, objects.len())),
            );
        }
        findings.extend(self.waivers.into_values());
        findings_report(&findings)
    }
}

pub(super) fn findings_report(findings: &[Value]) -> Value {
    json!({
        "format": "norn-checker/ontology-lint@1",
        "count": findings.len(),
        "findings": findings,
    })
}

fn is_foundation_root(ancestry: &Ancestry, anchor: &str) -> bool {
    anchor.starts_with(FOUNDATION_PREFIX)
        && ancestry.base_names.contains(anchor)
        && !ancestry.candidate_names.contains(anchor)
        && ancestry.parents.get(anchor).is_some_and(Vec::is_empty)
}

fn collapse(domain: &str, anchor: &str, rows: &[&Candidate], total: usize) -> Option<Value> {
    let shapes: BTreeSet<_> = rows.iter().map(|row| &row.shape).collect();
    if shapes.len() < MIN_COLLAPSED || rows.len().saturating_mul(4) < total.saturating_mul(3) {
        return None;
    }
    let artifact_id = rows.iter().map(|row| row.artifact_id.as_str()).min();
    let collapsed = rows.len();
    Some(json!({
        "severity": "warning",
        "code": "anchoring.domain.anchor_collapse",
        "artifactId": artifact_id,
        "pointer": "/payload/objectType/implements",
        "message": format!("domain {domain} anchors {collapsed} of {total} object types directly to {anchor} although their fields and lifecycles differ"),
    }))
}
