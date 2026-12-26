use std::collections::{BTreeMap, BTreeSet};

use norn_ir::ArtifactEnvelope;
use serde_json::Value;

use super::{EXT, SLOT, Site, array, at, codes};

pub(super) fn check(
    declared: &[(&ArtifactEnvelope, Value)],
    candidate_start: usize,
    out: &mut Vec<crate::Diagnostic>,
) {
    let mut editors: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    let mut granted: BTreeSet<&str> = BTreeSet::new();
    for (_, payload) in declared {
        let ext = at(payload, EXT);
        let contract = at(ext, "/action/contract");
        if let (Some(field), Some(object), Some(action)) = (
            at(ext, "/proseEdit").as_str(),
            at(contract, "/bindings/0/objectType").as_str(),
            at(contract, "/actionId").as_str(),
        ) {
            editors.insert((object, field), action);
        }
        if at(payload, "/policyId").is_string() {
            granted.extend(
                array(at(payload, "/rules"))
                    .iter()
                    .flat_map(|rule| array(at(rule, "/actions")))
                    .filter_map(Value::as_str),
            );
        }
    }
    for (artifact, payload) in declared.iter().skip(candidate_start) {
        let object = at(at(payload, EXT), "/object");
        let Some(name) = at(object, "/name").as_str() else {
            continue;
        };
        for (field, property) in at(object, "/properties").as_object().into_iter().flatten() {
            let editable = editors
                .get(&(name, field.as_str()))
                .is_some_and(|action| BTreeSet::contains(&granted, *action));
            if at(property, "/prose").as_bool() != Some(true) || editable {
                continue;
            }
            Site {
                artifact: &artifact.artifact_id,
                out,
            }
            .push(
                codes::PROSE_NO_EDITOR,
                &format!("{SLOT}/object/properties/{field}/prose"),
                format!(
                    "{name}.{field}: no access policy lets any role edit this T.prose field; grant Norn.edits({}, {field:?}) or state roles",
                    name.rsplit_once('.').map_or(name, |(_, local)| local)
                ),
            );
        }
    }
}
