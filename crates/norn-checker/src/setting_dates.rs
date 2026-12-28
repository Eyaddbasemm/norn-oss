use std::borrow::Borrow;
use std::collections::BTreeMap;

use norn_core::{SettingVersion, Settings, Value as CoreValue, utc_day};
use norn_ir::{ArtifactEnvelope, ArtifactPayload, SettingRoot};
use serde_json::{Value, json};

pub mod codes {
    pub const NEVER_IN_FORCE: &str = "setting.dates.never_in_force";
    pub const OVERLAP: &str = "setting.dates.overlap";
}

fn setting(artifact: &ArtifactEnvelope) -> Option<SettingRoot> {
    let ArtifactPayload::Setting(payload) = &artifact.payload else {
        return None;
    };
    payload.to_json_value().decode().ok()
}

#[must_use]
pub fn unreadable(artifacts: &[ArtifactEnvelope]) -> Vec<String> {
    artifacts
        .iter()
        .filter_map(setting)
        .flat_map(|root| {
            let key = root.setting_key;
            [
                ("effectiveFrom", Some(root.effective_from)),
                ("effectiveTo", root.effective_to),
            ]
            .into_iter()
            .filter_map(|(field, text)| text.map(|text| (field, text)))
            .filter(|(_, text)| utc_day(text).is_none())
            .map(|(field, text)| format!("{key} ({field} {text:?})"))
            .collect::<Vec<_>>()
        })
        .collect()
}

struct Dated<'a> {
    artifact_id: &'a str,
    root: SettingRoot,
    version: SettingVersion,
}

impl<'a> Dated<'a> {
    fn read(artifact: &'a ArtifactEnvelope) -> Option<Self> {
        let root = setting(artifact)?;
        let version = SettingVersion {
            from: utc_day(&root.effective_from)?,
            to: match root.effective_to.as_deref() {
                Some(text) => Some(utc_day(text)?),
                None => None,
            },
            value: CoreValue::Bool(true),
        };
        Some(Self {
            artifact_id: &artifact.artifact_id,
            root,
            version,
        })
    }

    fn period(&self) -> String {
        let from = &self.root.effective_from;
        match &self.root.effective_to {
            Some(to) => format!("{} ({from} to {to})", self.artifact_id),
            None => format!("{} (from {from})", self.artifact_id),
        }
    }
}

fn refused<'a, 'b: 'a>(versions: impl IntoIterator<Item = &'a Dated<'b>>) -> bool {
    let versions: Vec<_> = versions
        .into_iter()
        .map(|dated| dated.version.clone())
        .collect();
    versions.first().map(|first| first.from).is_some_and(|day| {
        let versions = BTreeMap::from([(String::new(), versions)]);
        Settings {
            today: day,
            versions,
        }
        .ambiguous()
        .is_some()
    })
}

pub(crate) fn findings<A: Borrow<ArtifactEnvelope>>(pool: &[A]) -> Vec<Value> {
    let mut seen = BTreeMap::new();
    for artifact in pool.iter().map(Borrow::borrow) {
        if let Some(dated) = Dated::read(artifact) {
            seen.insert(dated.artifact_id, dated);
        }
    }
    let mut by_key: BTreeMap<String, Vec<Dated<'_>>> = BTreeMap::new();
    for dated in seen.into_values() {
        by_key
            .entry(dated.root.setting_key.clone())
            .or_default()
            .push(dated);
    }
    let mut found = Vec::new();
    for (key, mut versions) in by_key {
        if !refused(&versions) {
            continue;
        }
        versions.sort_by_key(|dated| dated.version.from);
        let (never, in_force): (Vec<_>, Vec<_>) =
            versions.into_iter().partition(|dated| refused([dated]));
        found.extend(never.iter().map(|dated| {
            finding(
                codes::NEVER_IN_FORCE,
                dated,
                &format!(
                    "setting {key}: effectiveTo {} is not after effectiveFrom {}",
                    dated.root.effective_to.as_deref().unwrap_or_default(),
                    dated.root.effective_from
                ),
            )
        }));
        found.extend(in_force.windows(2).filter_map(|pair| {
            let [earlier, later] = pair else {
                return None;
            };
            refused([earlier, later]).then(|| {
                finding(
                    codes::OVERLAP,
                    later,
                    &format!(
                        "setting {key}: {} and {} overlap",
                        earlier.period(),
                        later.period()
                    ),
                )
            })
        }));
    }
    found
}

fn finding(code: &str, dated: &Dated<'_>, fault: &str) -> Value {
    json!({
        "severity": "warning",
        "code": code,
        "artifactId": dated.artifact_id,
        "pointer": "/payload/effectiveFrom",
        "message": format!("{fault}. Dates are compared by whole UTC day, and effectiveTo is the first day the version no longer applies. Any rule that reads this setting will refuse until this is corrected"),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "every drawn artifact is well formed")]
mod tests {
    use super::{Dated, findings, refused, unreadable};
    use norn_core::utc_day;
    use norn_ir::ArtifactEnvelope;
    use norn_testkit::hegel::{TestCase, generators as gs};
    use serde_json::{Value, json};

    const TEXTS: [&str; 10] = [
        "2026-01-01",
        "2026-01-01T08:00:00Z",
        "2026-01-01T17:00:00Z",
        "2026-01-01T23:30:00-02:00",
        "2026-01-02",
        "2026-02-28",
        "2026-02-30",
        "2026-03-01T00:00:00+03:00",
        "soon",
        "",
    ];

    fn drawn(tc: &TestCase, at: usize) -> ArtifactEnvelope {
        let text = || TEXTS[tc.draw(gs::integers::<usize>().max_value(9))];
        let key = ["demo.rate", "demo.limit"][usize::from(tc.draw(gs::booleans()))];
        let mut payload = json!({"settingVersion": "0.1", "settingKey": key,
            "valueType": "boolean", "value": true, "effectiveFrom": text(),
            "review": {"state": "active"}, "scopeRequired": []});
        if tc.draw(gs::booleans()) {
            payload["effectiveTo"] = json!(text());
        }
        serde_json::from_value(
            json!({"irVersion": "0.1", "artifactId": format!("demo.s{at}.setting"),
            "kind": "setting", "name": format!("s{at}"), "namespace": "demo", "scope": {},
            "version": "1.0.0", "lifecycle": "draft", "provenance": {"source": "authoring_sdk"},
            "dependencies": [], "payload": payload}),
        )
        .unwrap()
    }

    #[test]
    fn a_setting_is_reported_exactly_when_its_rules_would_refuse() {
        crate::hegel(256, |tc: TestCase| {
            let count = tc.draw(gs::integers::<usize>().max_value(12));
            let set: Vec<_> = (0..count).map(|at| drawn(&tc, at)).collect();
            let found = findings(&set);
            for key in ["demo.rate", "demo.limit"] {
                let dated: Vec<_> = set
                    .iter()
                    .filter_map(Dated::read)
                    .filter(|dated| dated.root.setting_key == key)
                    .collect();
                let named = |row: &&Value| {
                    row["message"]
                        .as_str()
                        .is_some_and(|message| message.starts_with(&format!("setting {key}:")))
                };
                assert_eq!(found.iter().any(|row| named(&row)), refused(&dated));
            }
            let texts = set.iter().flat_map(|artifact| {
                let root = super::setting(artifact).unwrap();
                [Some(root.effective_from), root.effective_to]
            });
            let wrong = texts.flatten().filter(|text| utc_day(text).is_none());
            assert_eq!(unreadable(&set).len(), wrong.count());
        });
    }
}
