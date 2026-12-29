from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "crates/norn-checker/src/proof_policy.json"
FLAGS = ["--crate-type=lib", "--edition=2024", "--no-cheating", "--num-threads", "1",
         "-Zcrate-attr=verus::untrusted"]
CHECKER = "crates/norn-cert/src/cert_core.rs"
FRONTIER = "crates/norn-checker/src/decision/frontier_core.rs"
RANK = "crates/norn-checker/src/feature_reachability/rank_core.rs"
FLOW = "crates/norn-checker/src/ifc/flow_core.rs"
BITS = "crates/norn-checker/src/ifc/v2/coverage_core.rs"
RESOLUTION = "crates/norn-kernel/src/quantity/resolution_core.rs"
CLAIMS = "crates/norn-kernel/src/action_commit/v2_claims_core.rs"
CAS = "crates/norn-kernel/src/commit_versions.rs"
COUNTER = "crates/norn-kernel/src/counter_identity.rs"
HISTORY = "crates/norn-cell/src/history_selection.rs"
REPLAY = "crates/norn-kernel/src/action_commit/v2_replay_core.rs"
REVISION = "crates/norn-cell/src/search/revision_core.rs"
SEARCH = "crates/norn-cell/src/search/visibility_core.rs"
PACKED = "crates/norn-mc/src/compact_core.rs"
CALLER = "crates/norn-api/src/privacy/read_binding.rs"
VISIBILITY = "crates/norn-api/src/privacy/row_visibility.rs"
PROJECTION = "crates/norn-api/src/privacy/projection_core.rs"
STORE = "crates/norn-cell/src/marking_evidence.rs"
VOUCH = "crates/norn-cell/src/record_vouch.rs"
COUNTS = "crates/norn-cell/src/count_groups.rs"
SUBJECTS = "crates/norn-cell/src/review_subjects.rs"
FUEL = "crates/norn-core/src/fuel_core.rs"
LIMITS_CORE = "crates/norn-kernel/src/limits_core.rs"
ARTIFACT_GOVERNANCE = "crates/norn-ir/src/artifact_governance.rs"
INTEGRITY = "crates/norn-ir/src/v2/integrity.rs"
SCALED_QUOTIENT = "crates/norn-core/src/scaled_quotient.rs"
EVOLUTION_TO_SOURCE = "verification/engine/evolution_to_source.rs"
EVOLUTION_TO_EXECUTION = "verification/engine/evolution_to_execution.rs"
VERSION_HANDOFF = "verification/engine/version_handoff.rs"
BRIDGE = "verification/engine/marking_to_grid.rs"
SEARCH_BRIDGE = "verification/engine/marking_to_search.rs"
FIELDS_BRIDGE = "verification/engine/grid_to_fields.rs"
CATALOGUE = "verification/engine/catalogue_bits.rs"
OVERFLOW = "verification/engine/catalogue_overflow.rs"
BOOKING = "verification/engine/booking_handoff.rs"
NONINTERFERENCE = "verification/engine/search_noninterference.rs"
SEARCH_FAULTS = {
    "search-withheld-row": ("_ => Access::Denied,", "Some(Disclosure::Withheld(_)) => Access::Full, _ => Access::Denied,"),
    "search-quarantined-row": ("_ => Access::Denied,", "Some(Disclosure::Quarantined) => Access::Full, _ => Access::Denied,"),
    "search-stale-index": ("visibility_core::projected_fields_valid(&row.field_evidence)", "true"),
    "search-hidden-predicate": ("include_bound_document(access, row.predicate_visible,", "include_bound_document(access, true,"),
    "search-substitute-type": ("row.candidate_type == row.binding.requested.object_type", "true"),
    "search-substitute-id": ("row.candidate_id == row.binding.requested.id", "true"),
    "search-substitute-version": ("version: row.binding.requested.version as u64,", "version: row.candidate.version,"),
    "search-substitute-segment": ("segment_idx: row.authorized_segment,", "segment_idx: row.candidate.segment_idx,"),
    "search-substitute-document": ("doc_id: row.authorized_document,", "doc_id: row.candidate.doc_id,"),
    "search-restricted-document": ("if row.restricted { Access::Limited }", "if false { Access::Limited }"),
}
REQUEST_FAULTS = {
    "substitute-host-actor": ("actor: binding.actor,", "actor: evidence.subject_id,"),
    "substitute-active-principal": ("binding.active_subject,", "evidence.subject_id,"),
    "substitute-requested-id": ("id: binding.requested.id,", "id: evidence.resource_id,"),
    "substitute-physical-scope": ("physical_scope: binding.host_scope,", "physical_scope: binding.scope,"),
    "substitute-policy-scope": ("evidence.resource_scope,", "binding.authz_scope,"),
    "invent-request-scope": ("evidence.request_scope,", "Some(binding.authz_scope),"),
    "substitute-capability-name": ("evidence.policy_capability,", "read_binding::read_capability_name(capability),"),
}
LABEL_FLOW_FAULTS = {
    "permit-unknown-label": ("None => false,", "None => true,"),
    "grant-unknown-lineage": ('entry.id.as_str() != "norn.unknown-lineage"', "true"),
    "substitute-catalog-entry": ("entry.catalog_id.as_str() == entry.id.as_str()", "true"),
    "use-hierarchy-without-reveal": ("review_subjects::contains_exact(reveals, entry.id.as_str())", "true"),
    "check-label-against-self": (
        "clearance.level,\n                    clearance.local_only,\n                    &clearance.compartments,",
        "entry.label.level,\n                    entry.label.local_only,\n                    &entry.label.compartments,",
    ),
}
LABEL_SEQ_FAULTS = {
    "accept-denied-required-label": ("return false;", "return true;"),
    "deny-all-required-labels": ("\n        true", "\n        false"),
}
OCCURRENCE_FAULTS = {
    "substitute-occurrence-scope": ("binding.stored_scope == binding.host_scope", "binding.scope == binding.host_scope"),
    "ignore-occurrence-host-scope": ("binding.stored_scope == binding.host_scope", "true"),
    "use-wrong-clearance": (
        "all_labels_flow(&binding.occurrence_labels, &binding.clearance, &binding.reveals)",
        "all_labels_flow(&binding.occurrence_labels, &ClassificationLabel { level: 4u8, local_only: true, compartments: Vec::new() }, &binding.reveals)",
    ),
    "omit-occurrence-labels": ("all_labels_flow(&binding.occurrence_labels, &binding.clearance, &binding.reveals)", "true"),
    "omit-identity-labels": ("all_labels_flow(&binding.identity_labels, &binding.clearance, &binding.reveals)", "true"),
    "omit-action-field-labels": ("all_labels_flow(&binding.action_field_labels, &binding.clearance, &binding.reveals)", "true"),
    "deny-all-occurrence": ("binding.stored_scope == binding.host_scope", "false"),
}
HANDOFF_FAULTS = {
    "use-other-review-type": ("binding.requested.object_type, &binding.chain,", "binding.requested.id, &binding.chain,"),
    "replace-review-subjects": ("&binding.aliases, &binding.review_subjects,", "&binding.aliases, &binding.chain,"),
    "replace-ancestor-chain": ("binding.requested.object_type, &binding.chain,", "binding.requested.object_type, &binding.review_subjects,"),
    "reuse-population-for-values": ("&binding.values_binding, ReadCapability::Values", "&binding.population_binding, ReadCapability::Values"),
    "ignore-bound-population": ("row_population && request_binding_matches(binding, &binding.population_binding, ReadCapability::Population)", "row_population"),
    "ignore-bound-values": ("row_values\n            && request_binding_matches(binding, &binding.values_binding, ReadCapability::Values)", "row_values"),
    "replace-released-identity": ("binding.requested.id, binding.scope", "binding.requested.object_type, binding.scope"),
    "drop-slot-evidence": ("let evidence = read_all(binding, count, slots);", "let evidence = true;"),
    "project-after-revocation": ("grant(occurrence, values)", "grant(occurrence, true)"),
    "skip-disclosure": ("grant(occurrence, values)", "grant(true, values)"),
    "skip-source-population": ("grant(source_population, source_values)", "grant(true, source_values)"),
    "skip-source-values": ("grant(source_population, source_values)", "grant(source_population, true)"),
}

CONTROLS = [
    ("accept-wrong-certificate", "admission-soundness", CHECKER, "admit",
     "Evidence::Checked => binding_matches(claimed, expected)", "Evidence::Checked => true"),
    ("accept-negative-farkas-multiplier", "admission-soundness", CHECKER, "verify_farkas_matrix",
     "if !all_multipliers_nonneg(multipliers)", "if false"),
    ("accept-uncancelled-farkas-column", "admission-soundness", CHECKER, "verify_farkas_matrix",
     "if col_sum != 0_i128 {\n                    return false;",
     "if col_sum != 0_i128 {\n                    return true;"),
    ("accept-farkas-column-overflow", "admission-soundness", CHECKER, "verify_farkas_matrix",
     "None => return false,", "None => return true,"),
    ("accept-nonnegative-farkas-rhs", "admission-soundness", CHECKER, "verify_farkas_matrix",
     "if rhs_sum >= 0_i128 {\n        return false;",
     "if rhs_sum >= 0_i128 {\n        return true;"),
    ("accept-farkas-rhs-overflow", "admission-soundness", CHECKER, "verify_farkas_matrix",
     "let Some(rhs_sum) = farkas_weighted_sum(rhs, multipliers) else {\n        return false;",
     "let Some(rhs_sum) = farkas_weighted_sum(rhs, multipliers) else {\n        return true;"),
    ("reject-valid-farkas-matrix", "feature-completeness", CHECKER, "verify_farkas_matrix",
     "matches!(farkas_evidence(0_u64, 0_u64, rhs_sum), Evidence::Checked)", "false"),
    ("accept-farkas-weighted-mul-overflow", "admission-soundness", CHECKER, "farkas_weighted_sum",
     "let Some(product) = m.checked_mul(v) else {\n"
     "            #[cfg(verus_keep_ghost)]\n"
     "            proof! {\n"
     "                if weighted_sum_fits(multipliers@, values@, values@.len()) {\n"
     "                    lemma_weighted_sum_fits_prefix(\n"
     "                        multipliers@,\n"
     "                        values@,\n"
     "                        (i + 1) as nat,\n"
     "                        values@.len(),\n"
     "                    );\n"
     "                    assert(false);\n"
     "                }\n"
     "            }\n"
     "            return None;",
     "let Some(product) = m.checked_mul(v) else {\n"
     "            return Some(0_i128);"),
    ("accept-farkas-weighted-add-overflow", "admission-soundness", CHECKER, "farkas_weighted_sum",
     "let Some(next) = acc.checked_add(product) else {\n"
     "            #[cfg(verus_keep_ghost)]\n"
     "            proof! {\n"
     "                if weighted_sum_fits(multipliers@, values@, values@.len()) {\n"
     "                    lemma_weighted_sum_fits_prefix(\n"
     "                        multipliers@,\n"
     "                        values@,\n"
     "                        (i + 1) as nat,\n"
     "                        values@.len(),\n"
     "                    );\n"
     "                    assert(false);\n"
     "                }\n"
     "            }\n"
     "            return None;",
     "let Some(next) = acc.checked_add(product) else {\n"
     "            return Some(acc);"),
    ("accept-farkas-column-mul-overflow", "admission-soundness", CHECKER, "farkas_column_sum",
     "let Some(product) = m.checked_mul(coeff) else {\n"
     "            #[cfg(verus_keep_ghost)]\n"
     "            proof! {\n"
     "                if column_sum_fits(multipliers@, rows_view(rows@), rows@.len(), col as int) {\n"
     "                    lemma_column_sum_fits_prefix(\n"
     "                        multipliers@,\n"
     "                        rows_view(rows@),\n"
     "                        (i + 1) as nat,\n"
     "                        rows@.len(),\n"
     "                        col as int,\n"
     "                    );\n"
     "                    assert(false);\n"
     "                }\n"
     "            }\n"
     "            return None;",
     "let Some(product) = m.checked_mul(coeff) else {\n"
     "            return Some(0_i128);"),
    ("accept-farkas-column-add-overflow", "admission-soundness", CHECKER, "farkas_column_sum",
     "let Some(next) = acc.checked_add(product) else {\n"
     "            #[cfg(verus_keep_ghost)]\n"
     "            proof! {\n"
     "                if column_sum_fits(multipliers@, rows_view(rows@), rows@.len(), col as int) {\n"
     "                    lemma_column_sum_fits_prefix(\n"
     "                        multipliers@,\n"
     "                        rows_view(rows@),\n"
     "                        (i + 1) as nat,\n"
     "                        rows@.len(),\n"
     "                        col as int,\n"
     "                    );\n"
     "                    assert(false);\n"
     "                }\n"
     "            }\n"
     "            return None;",
     "let Some(next) = acc.checked_add(product) else {\n"
     "            return Some(acc);"),
    ("admit-out-of-range-edge", "admission-soundness", RANK, "build_rank_targets",
     "return None;", "return Some(targets);"),
    ("erase-declared-nodes", "feature-completeness", RANK, "build_rank_targets",
     "\n    Some(targets)", "\n    Some(Vec::new())"),
    ("accept-all-lifecycle-ranks", "admission-soundness", RANK, "validate_rank_targets",
     "Some((targets, valid))", "Some((targets, true))"),
    ("deny-all-lifecycle-ranks", "feature-completeness", RANK, "validate_rank_targets",
     "Some((targets, valid))", "Some((targets, false))"),
    ("accept-unrooted-rank", "feature-completeness", RANK, "validate_target",
     "Some(rank) => rank > 0 && has_predecessor", "Some(rank) => rank > 0"),
    ("trust-initial-edge", "feature-completeness", RANK, "validate_target",
     "if source.initial { Some(0) } else { source.rank }", "if source.initial { return true; } else { source.rank }"),
    ("accept-invalid-rank-list", "feature-completeness", RANK, "validate_targets",
     "if !validate_target(targets, index) {\n            return false;",
     "if !validate_target(targets, index) {\n            return true;"),
    ("ignore-path-coverage", "execution-refinement", FRONTIER, "dominates",
     "&& candidate.covered_paths >= other.covered_paths", "&& true"),
    ("discard-efficient-plan", "feature-completeness", FRONTIER, "is_nondominated",
     "\n    true", "\n    false"),
    ("advance-closed-receipt-past-end", "execution-refinement", HISTORY, "receipt_last_sequence",
     "first.checked_sub(1_u64)", "first.checked_sub(0_u64)"),
    ("admit-zero-receipt-origin", "execution-refinement", HISTORY, "receipt_last_sequence",
     "None => None", "None => Some(count)"),
    ("ignore-receipt-events", "execution-refinement", HISTORY, "receipt_last_sequence",
     "prior.checked_add(count)", "Some(prior)"),
    ("canonicalize-to-leaf", "execution-refinement", COUNTER, "canonical_fact",
     "match path.last()", "match path.first()"),
    ("substitute-canonical-id", "execution-refinement", COUNTER, "canonical_fact",
     "(root, id)", '(root, "")'),
    ("discard-unknown-type", "execution-refinement", COUNTER, "canonical_fact",
     "None => (leaf, id)", 'None => ("", id)'),
    ("accept-path-for-another-type", "admission-soundness", COUNTER, "rooted_chain",
     "if first != leaf {\n        return None;", "if first != leaf {\n        return Some(Vec::new());"),
    ("accept-broken-parent-link", "admission-soundness", COUNTER, "rooted_chain",
     "if !linked {\n            return None;", "if !linked {\n            return Some(names);"),
    ("accept-truncated-terminal", "admission-soundness", COUNTER, "rooted_chain",
     "if !linked {\n            return None;",
     "if !linked {\n            if parent.is_some() && path.len() == 1 {\n"
     "                names.push(name.to_owned());\n                return Some(names);\n            }\n            return None;"),
    ("swap-rooted-chain-order", "execution-refinement", COUNTER, "rooted_chain",
     "\n    Some(names)", "\n    let last = names.pop();\n    let prev = names.pop();\n"
     "    if let Some(item) = last { names.push(item); }\n"
     "    if let Some(item) = prev { names.push(item); }\n    Some(names)"),
    ("reject-all-rooted-chains", "feature-completeness", COUNTER, "rooted_chain",
     "\n    Some(names)", "\n    None"),
    ("invert-byte-order", "execution-refinement", COUNTER, "compare_names",
     "assert(bytes_lt(left_bytes@, right_bytes@));\n            }\n            return NameOrder::Less;",
     "assert(bytes_lt(left_bytes@, right_bytes@));\n            }\n            return NameOrder::Greater;"),
    ("treat-prefix-as-equal", "execution-refinement", COUNTER, "compare_names",
     "assert(bytes_lt(left_bytes@, right_bytes@));\n        }\n        return NameOrder::Less;",
     "assert(bytes_lt(left_bytes@, right_bytes@));\n        }\n        return NameOrder::Equal;"),
    ("accept-unordered-pair", "admission-soundness", COUNTER, "is_strictly_ordered",
     "            return false;\n        }\n",
     "            return true;\n        }\n"),
    ("reject-ordered-definitions", "feature-completeness", COUNTER, "is_strictly_ordered",
     "\n    true", "\n    false"),
    ("miss-present-name", "feature-completeness", COUNTER, "contains_name",
     "return true;", "return false;"),
    ("accept-absent-name", "admission-soundness", COUNTER, "contains_name",
     "\n    false", "\n    true"),
    ("accept-unordered-migration-definitions", "admission-soundness", COUNTER, "check_parent_compatibility",
     "return ParentCompatibility::UnorderedDefinitions;", "return ParentCompatibility::Preserved;"),
    ("accept-reparented-type", "admission-soundness", COUNTER, "check_parent_compatibility",
     "if let Some((object_type, previous_parent, candidate_parent)) =\n"
     "        check_shared_parents(previous, candidate)\n"
     "    {\n"
     "        return ParentCompatibility::ParentChanged {\n"
     "            object_type,\n"
     "            previous_parent,\n"
     "            candidate_parent,\n"
     "        };\n"
     "    }",
     "if check_shared_parents(previous, candidate).is_some() {\n"
     "        return ParentCompatibility::Preserved;\n"
     "    }"),
    ("accept-missing-migration-parent", "admission-soundness", COUNTER, "check_parent_compatibility",
     "if let Some((object_type, parent)) = find_missing_parent(candidate) {\n"
     "        return ParentCompatibility::MissingParent {\n"
     "            object_type,\n"
     "            parent,\n"
     "        };\n"
     "    }",
     "if find_missing_parent(candidate).is_some() {\n"
     "        return ParentCompatibility::Preserved;\n"
     "    }"),
    ("swap-migration-parent-change", "execution-refinement", COUNTER, "check_parent_compatibility",
     "previous_parent,\n            candidate_parent,",
     "previous_parent: candidate_parent,\n            candidate_parent: previous_parent,"),
    ("reject-compatible-migration", "feature-completeness", COUNTER, "check_parent_compatibility",
     "\n    ParentCompatibility::Preserved", "\n    ParentCompatibility::UnorderedDefinitions"),
    ("accept-missing-catalog-link", "admission-soundness", COUNTER, "walk_ancestry",
     "walk_missing_has_no_catalog_path(leaf@, limit, lookup, path, next);\n            }\n            return None;",
     "walk_missing_has_no_catalog_path(leaf@, limit, lookup, path, next);\n            }\n            return Some(chain);"),
    ("accept-mismatched-catalog-entry", "admission-soundness", COUNTER, "walk_ancestry",
     "walk_mismatch_has_no_catalog_path(leaf@, limit, lookup, path, next, pushed_entry, name, parent);\n            }\n            return None;",
     "walk_mismatch_has_no_catalog_path(leaf@, limit, lookup, path, next, pushed_entry, name, parent);\n            }\n            return Some(chain);"),
    ("accept-cyclic-catalog-walk", "admission-soundness", COUNTER, "walk_ancestry",
     "\n    None", "\n    Some(chain)"),
    ("truncate-catalog-walk", "execution-refinement", COUNTER, "walk_ancestry",
     "return Some(chain);", "return Some(Vec::new());"),
    ("reject-all-catalog-walks", "feature-completeness", COUNTER, "walk_ancestry",
     "return Some(chain);", "return None;"),
    ("read-leaf-counter", "execution-refinement", HISTORY, "storage_root",
     "chain.first()?.as_str()", "chain.last()?.as_str()"),
    ("ignore-requested-type", "execution-refinement", HISTORY, "storage_root",
     "chain.last()?.as_str() != requested", "false"),
    ("discard-addressable-type", "feature-completeness", HISTORY, "storage_root",
     "Some(chain.first()?.as_str())", "None"),
    ("invent-first-fact-version", "execution-refinement", HISTORY, "decode_high_water",
     "None => Some(0_u64)", "None => Some(1_u64)"),
    ("ignore-counter-bound", "execution-refinement", HISTORY, "decode_high_water",
     "stored <= limit", "true"),
    ("discard-valid-fact-version", "feature-completeness", HISTORY, "decode_high_water",
     "u64::try_from(stored).ok()", "None"),
    ("reuse-other-source-version", "execution-refinement", REPLAY, "reusable_source_version",
     "held == expected", "true"),
    ("skip-unfenced-source-read", "execution-refinement", REPLAY, "reusable_source_version",
     "Some(_) | None => None", "Some(_) | None => Some(expected)"),
    ("accept-stale-commit", "execution-refinement", CAS, "compare_version",
     "current != expected", "current < expected"),
    ("reject-current-commit", "feature-completeness", CAS, "compare_version",
     "current != expected", "current == expected"),
    ("lose-commit-read-error", "execution-refinement", CAS, "compare_version",
     "Err(error) => Err(error)", "Err(_) => Ok(None)"),
    ("swap-commit-versions", "execution-refinement", CAS, "compare_version",
     "Ok(Some((key, expected, current)))", "Ok(Some((key, current, expected)))"),
    ("publish-other-slot", "execution-refinement", REPLAY, "same_authorized_call",
     "approved.slot == submitted.slot", "true"),
    ("publish-other-turn", "execution-refinement", REPLAY, "same_authorized_call",
     "approved.turn == submitted.turn", "true"),
    ("publish-other-artifact", "admission-soundness", REPLAY, "same_authorized_call",
     "same_optional_text(approved.artifact, submitted.artifact)", "true"),
    ("publish-other-version", "admission-soundness", REPLAY, "same_authorized_call",
     "same_optional_text(approved.version, submitted.version)", "true"),
    ("publish-other-input", "execution-refinement", REPLAY, "same_authorized_call",
     "&submitted.identity, &approved.identity, inputs", "&submitted.identity, &approved.identity, (inputs.0, inputs.0)"),
    ("publish-other-actor", "information-flow", REPLAY, "same_authorized_call",
     "&submitted.identity, &approved.identity, inputs", "&approved.identity, &approved.identity, inputs"),
    ("publish-incomplete-source-set", "execution-refinement", REPLAY, "check_publication_sources",
     "if sources.len() != live.len() {\n        return SourceCheck::Incomplete;",
     "if sources.len() != live.len() {\n        return SourceCheck::Current;"),
    ("publish-stale-source", "execution-refinement", REPLAY, "check_publication_sources",
     "return SourceCheck::Changed(i, *expected, *actual);", "return SourceCheck::Current;"),
    ("publish-wrong-conflict", "execution-refinement", REPLAY, "check_publication_sources",
     "return SourceCheck::Changed(i, *expected, *actual);", "return SourceCheck::Changed(i, *actual, *expected);"),
    ("refuse-current-sources", "feature-completeness", REPLAY, "check_publication_sources",
     "\n    SourceCheck::Current", "\n    SourceCheck::Incomplete"),
    ("replay-ignore-consume", "execution-refinement", REPLAY, "is_empty_delta", "delta.consume == 0", "true"),
    ("replay-ignore-produce", "execution-refinement", REPLAY, "is_empty_delta", "delta.produce == 0", "true"),
    ("replay-ignore-pin", "execution-refinement", REPLAY, "is_empty_delta", "delta.pin == 0", "true"),
    ("replay-unclaimed-delta", "execution-refinement", REPLAY, "claim_delta_bound", "is_empty_delta(delta)", "true"),
    ("replay-wrong-digest", "execution-refinement", REPLAY, "claim_delta_bound", "expected == actual", "true"),
    ("replay-missing-digest", "execution-refinement", REPLAY, "claim_delta_bound", "ComputedDigest::Unavailable => false", "ComputedDigest::Unavailable => true"),
    ("replay-missing-binding", "execution-refinement", REPLAY, "same_optional_text", "=> false", "=> true"),
    ("replay-changed-claim", "execution-refinement", REPLAY, "same_claim_digest", "=> a == b", "=> true"),
    ("replay-changed-trace", "execution-refinement", REPLAY, "same_trace", "a.trace_id == b.trace_id", "true"),
    ("replay-changed-intent", "execution-refinement", REPLAY, "same_trace", "same_optional_text(a.intent_ref, b.intent_ref)", "true"),
    ("replay-changed-session", "execution-refinement", REPLAY, "same_trace", "same_optional_text(a.session_digest, b.session_digest)", "true"),
    ("replay-changed-action", "execution-refinement", REPLAY, "same_call_identity", "recorded.action_id == call.action_id", "true"),
    ("replay-changed-type", "execution-refinement", REPLAY, "same_call_identity", "recorded.object_type == call.object_type", "true"),
    ("replay-changed-key", "execution-refinement", REPLAY, "same_call_identity", "recorded.object_key == call.object_key", "true"),
    ("replay-changed-actor", "information-flow", REPLAY, "same_call_identity", "recorded.actor == call.actor", "true"),
    ("replay-changed-rule", "execution-refinement", REPLAY, "same_call_identity", "same_optional_text(recorded.rule_binding, call.rule_binding)", "true"),
    ("replay-ignore-trace", "execution-refinement", REPLAY, "same_call_identity", "same_trace(recorded.trace, call.trace)", "true"),
    ("replay-ignore-claim", "execution-refinement", REPLAY, "same_call_identity", "same_claim_digest(recorded.claim_binding, call.claim_binding)", "true"),
    ("replay-changed-payload", "execution-refinement", REPLAY, "same_call_identity", "&& payloads.0 == payloads.1", "&& true"),
    ("replay-unbound", "execution-refinement", REPLAY, "decide_v2_replay", "if !claim_delta_bound(call.claim_binding, computed, delta)", "if false"),
    ("replay-mismatch", "execution-refinement", REPLAY, "decide_v2_replay", "if same_call_identity(&identity, call, payloads)", "if true"),
    ("replay-mismatch-as-fresh", "execution-refinement", REPLAY, "decide_v2_replay", "V2ReplayDecision::ReplayMismatch", "V2ReplayDecision::Fresh"),
    ("reject-new-bound-call", "feature-completeness", REPLAY, "decide_v2_replay", "StoredCall::Empty => V2ReplayDecision::Fresh", "StoredCall::Empty => V2ReplayDecision::ReplayMismatch"),
    ("consume-twice", "execution-refinement", CLAIMS, "decide",
     "KeyState::Consumed) => {\n            Err(KeyRefusal::AlreadyConsumed)",
     "KeyState::Consumed) => {\n            Ok(version)"),
    ("reopen-terminal-reservation", "execution-refinement", RESOLUTION, "decide",
     "if !matches!(status, ReservationStatus::Open) {", "if false {"),
    ("post-at-expiry", "execution-refinement", RESOLUTION, "decide",
     "let expired = now >= deadline;", "let expired = now > deadline;"),
    ("close-partial-reservation", "feature-completeness", RESOLUTION, "finish",
     "if complete {", "if true {"),
    ("admit-already-expired-reservation", "execution-refinement", RESOLUTION, "reserve_deadline_valid",
     "now < deadline", "now <= deadline"),
    ("accept-overheld-positive-leg", "execution-refinement", RESOLUTION, "leg_remaining_valid",
     "remaining <= total", "true"),
    ("accept-sign-flipped-negative-leg", "execution-refinement", RESOLUTION, "leg_remaining_valid",
     "remaining <= 0_i128", "true"),
    ("accept-zero-resolution-slice", "execution-refinement", RESOLUTION, "slice_remainder",
     "selected > 0_i128", "selected >= 0_i128"),
    ("accept-excess-resolution-slice", "execution-refinement", RESOLUTION, "slice_remainder",
     "selected <= remaining", "true"),
    ("drop-zero-leg-subtraction", "feature-completeness", RESOLUTION, "subtract_remaining",
     "Some(remaining)", "None"),
    ("skip-required-compiled-labels", "information-flow", BITS, "covers_bits",
     "required & !covered == 0", "true"),
    ("substitute-grants-for-required-bits", "information-flow", BITS, "covers_bits",
     "required & !covered == 0", "grants & !covered == 0"),
    ("reject-all-compiled-labels", "feature-completeness", BITS, "covers_bits",
     "required & !covered == 0", "false"),
    ("approve-ungranted-name", "information-flow", SUBJECTS, "contains_exact",
     "\n    false", "\n    true"),
    ("ignore-explicit-name", "feature-completeness", SUBJECTS, "contains_exact",
     "return true;", "return false;"),
    ("grant-unused-compartment", "information-flow", FLOW, "closure_row",
     "\n    mask", "\n    mask | (1_u64 << 63)"),
    ("discard-compiled-grants", "feature-completeness", FLOW, "closure_row",
     "\n    mask", "\n    0_u64"),
    ("omit-compiled-grant-table", "feature-completeness", FLOW, "closure_rows",
     "\n    rows", "\n    Vec::new()"),
    ("drop-review-supertype", "information-flow", SUBJECTS, "model_is_a",
     "contains_exact(chain, ancestor)", "false"),
    ("ignore-review-interface", "information-flow", SUBJECTS, "model_is_a",
     "alias_contains(aliases, ancestor)", "false"),
    ("release-reviewed-record", "information-flow", SUBJECTS, "quarantined_for_subjects",
     "return true;", "return false;"),
    ("quarantine-every-record", "feature-completeness", SUBJECTS, "quarantined_for_subjects",
     "\n    false", "\n    true"),
    ("prefix-without-compartment-boundary", "information-flow", FLOW, "covers",
     "Some(byte) => *byte == b'.',", "Some(_) => true,"),
    ("reject-exact-compartment", "feature-completeness", FLOW, "covers",
     "return true;", "return false;"),
    ("discard-matching-grant", "feature-completeness", FLOW, "has_grant",
     "return true;", "return false;"),
    ("accept-unsatisfied-compartment", "information-flow", FLOW, "paths_flow",
     "assert(!all_covered(required@, grants@));\n            }\n            return false;",
     "assert(!all_covered(required@, grants@));\n            }\n            return true;"),
    ("ignore-local-classification", "information-flow", FLOW, "flows",
     "(!source_local || destination_local)", "true"),
    ("ignore-classification-level", "information-flow", FLOW, "flows",
     "source_level <= destination_level", "true"),
    ("bypass-compartments", "information-flow", FLOW, "flows",
     "paths_flow(required, grants)", "true"),
    ("reject-all-flow", "feature-completeness", FLOW, "flows",
     "paths_flow(required, grants)", "false"),
    ("alias-population-and-values", "information-flow", CALLER, "read_capability_name",
     'ReadCapability::Values => "norn.read.values"', 'ReadCapability::Values => "norn.read.population"'),
    ("accept-unspecified-scope", "information-flow", CALLER, "same_optional_text",
     "_ => false,", "_ => true,"),
    ("ignore-organization", "information-flow", CALLER, "same_scope_fields",
     "left.org == right.org", "true"),
    ("ignore-tenant", "information-flow", CALLER, "same_scope_fields",
     "same_optional_text(left.tenant, right.tenant)", "true"),
    ("ignore-workspace", "information-flow", CALLER, "same_scope_fields",
     "same_optional_text(left.workspace, right.workspace)", "true"),
    ("ignore-environment", "information-flow", CALLER, "same_scope_fields",
     "same_optional_text(left.environment, right.environment)", "true"),
    ("ignore-business-unit", "information-flow", CALLER, "same_scope_fields",
     "same_optional_text(left.business_unit, right.business_unit)", "true"),
    ("ignore-actor-mapping", "information-flow", CALLER, "mapped_read_matches",
     "input.subject_id != input.actor", "false"),
    ("deny-all-actor-mappings", "feature-completeness", CALLER, "mapped_read_matches",
     "input.subject_id != input.actor", "true"),
    ("reuse-another-collection", "information-flow", CALLER, "mapped_read_matches",
     "input.resource_id == input.requested_type", "true"),
    ("reuse-another-row", "information-flow", CALLER, "mapped_read_matches",
     "input.resource_id == row.id", "true"),
    ("reuse-another-type", "information-flow", CALLER, "mapped_read_matches",
     "input.resource_type == row.object_type", "true"),
    ("reuse-another-cell", "information-flow", CALLER, "mapped_read_matches",
     "row.scope == input.physical_scope", "true"),
    ("ignore-request-scope", "information-flow", CALLER, "scoped_read_matches",
     "same_scope_fields(scope, physical)", "true"),
    ("ignore-resource-scope", "information-flow", CALLER, "scoped_read_matches",
     "same_scope_fields(resource, physical)", "true"),
    ("assume-ambient-scope", "information-flow", CALLER, "scoped_read_matches",
     "return false;", "return true;"),
    ("ignore-population-action", "information-flow", CALLER, "scoped_read_matches",
     'action_id == "norn.read"', "true"),
    ("ignore-policy-subject", "information-flow", CALLER, "policy_read_matches",
     "active_subject == subject", "true"),
    ("ignore-policy-capability", "information-flow", CALLER, "policy_read_matches",
     "requested == read_capability_name(capability)", "true"),
    ("ignore-policy-action", "information-flow", CALLER, "policy_read_matches",
     'action == "norn.read"', "true"),
    ("deny-every-policy-request", "feature-completeness", CALLER, "policy_read_matches",
     "active_subject == subject", "false"),
    ("accept-missing-policy-identity", "information-flow", CALLER, "retained_authority_matches",
     "None => !required", "None => true"),
    ("accept-stale-policy-version", "information-flow", CALLER, "retained_authority_matches",
     "revision == installed_version", "true"),
    ("accept-stale-policy-epoch", "information-flow", CALLER, "retained_authority_matches",
     "active == installed_version", "true"),
    ("accept-unrelated-policy-receipt", "information-flow", CALLER, "retained_authority_matches",
     "receipt == installed_receipt", "true"),
    ("deny-current-policy", "feature-completeness", CALLER, "retained_authority_matches",
     "active == installed_version", "false"),
    ("weaken-refuse-strength", "information-flow", PROJECTION, "mask_strength",
     "MaskKind::Refuse => 4_u8,", "MaskKind::Refuse => 1_u8,"),
    ("weaken-null-to-redacted", "information-flow", PROJECTION, "mask_strength",
     "MaskKind::Null => 3_u8,", "MaskKind::Null => 2_u8,"),
    ("prefer-weaker-last-n", "information-flow", PROJECTION, "is_stronger",
     "count < old", "count > old"),
    ("override-equal-strength-tie", "execution-refinement", PROJECTION, "is_stronger",
     "mask_strength(candidate) > mask_strength(current)", "mask_strength(candidate) >= mask_strength(current)"),
    ("accept-unknown-marking-selection", "information-flow", PROJECTION, "select_strongest",
     "select_strongest_none_iff(entries@);\n            }\n            return None;", "select_strongest_none_iff(entries@);\n            }\n            return chosen;"),
    ("drop-strongest-selection", "feature-completeness", PROJECTION, "select_strongest",
     "\n    chosen", "\n    None"),
    ("permit-reveal-on-empty-markings", "information-flow", PROJECTION, "reveal_permitted",
     "if entries.is_empty() {\n        return false;", "if entries.is_empty() {\n        return true;"),
    ("permit-ungranted-or-unknown-reveal", "information-flow", PROJECTION, "reveal_permitted",
     "assert(!reveal_permitted_spec(entries@));\n            }\n            return false;", "assert(!reveal_permitted_spec(entries@));\n            }\n            return true;"),
    ("deny-all-reveals", "feature-completeness", PROJECTION, "reveal_permitted",
     "\n    true", "\n    false"),
    ("emit-pseudonym-without-key", "information-flow", PROJECTION, "apply_mask",
     "else if has_pseudonym_key {", "else if true {"),
    ("keep-refused-value", "information-flow", PROJECTION, "apply_mask",
     "MaskKind::Refuse => (MaskMode::Refuse, MaskedValue::Removed),", "MaskKind::Refuse => (MaskMode::Refuse, MaskedValue::KeepNull),"),
    ("expose-short-last-n-full-value", "information-flow", PROJECTION, "last_n_tail_start",
     "if char_len > keep {", "if char_len >= keep {"),
    ("release-marked-field-raw", "information-flow", PROJECTION, "project_field",
     "if entries.is_empty() {", "if true {"),
    ("allow-reveal-on-unknown-marking", "information-flow", PROJECTION, "project_field",
     "revealable: false,", "revealable: true,"),
    ("unwithhold-unknown-marking", "information-flow", PROJECTION, "project_field",
     "withheld: true,", "withheld: false,"),
    ("fail-open-unknown-marking", "information-flow", PROJECTION, "project_field",
     "mode: MaskMode::Refuse,\n            value: MaskedValue::Removed,", "mode: MaskMode::Redacted,\n            value: MaskedValue::Redacted,"),
    ("unwithhold-refused-field", "information-flow", PROJECTION, "project_field",
     "let withheld = matches!(mode, MaskMode::Refuse);", "let withheld = false;"),
    ("grant-all-projected-reveals", "information-flow", PROJECTION, "project_field",
     "let revealable = reveal_permitted(entries);", "let revealable = true;"),
    ("drop-all-projected-fields", "feature-completeness", PROJECTION, "project_reversed_fields",
     "\n    result", "\n    Vec::new()"),
    ("drop-row-projection-output", "feature-completeness", PROJECTION, "project_fields",
     "project_reversed_fields(reversed, has_pseudonym_key)", "Vec::new()"),
    ("ignore-source-population", "information-flow", VISIBILITY, "compose",
     "if matches!(row, Grant::Hidden) || matches!(source, Grant::Hidden) {", "if matches!(row, Grant::Hidden) {"),
    ("ignore-source-values", "information-flow", VISIBILITY, "compose",
     "else if matches!(row, Grant::Values) && matches!(source, Grant::Values) {", "else if matches!(row, Grant::Values) {"),
    ("ignore-missing-markings", "information-flow", VISIBILITY, "decide",
     "if !evidence {", "if false {"),
    ("return-revoked-value", "information-flow", VISIBILITY, "decide",
     "(Grant::Population, false) => Presentation::Withhold",
     "(Grant::Population, false) => Presentation::Project"),
    ("wrong-object-grant", "information-flow", VISIBILITY, "bind_row",
     "identity.id == evidence.id", "true"),
    ("wrong-type-grant", "information-flow", VISIBILITY, "bind_row",
     "identity.object_type == evidence.object_type", "true"),
    ("wrong-scope-grant", "information-flow", VISIBILITY, "bind_row",
     "identity.scope == evidence.scope", "true"),
    ("grant-zero-revision", "information-flow", VISIBILITY, "bind_row",
     "payload.version > 0", "true"),
    ("wrong-revision-grant", "information-flow", VISIBILITY, "bind_row",
     "payload.version == evidence.version", "true"),
    ("ignore-row-occurrence", "information-flow", VISIBILITY, "bind_row",
     "grant(evidence.occurrence, values)", "grant(true, values)"),
    ("replace-quarantine-state", "information-flow", VISIBILITY, "bind_row",
     "evidence.held,", "false,"),
    ("erase-aligned-rows", "feature-completeness", VISIBILITY, "disclose_matching_rows",
     "Some(disclose_reversed_rows(prepared))", "Some(Vec::new())"),
    ("accept-truncated-evidence", "information-flow", VISIBILITY, "disclose_matching_rows",
     "if rows.len() != evidence.len() {\n        return None;", "if rows.len() != evidence.len() {\n        return Some(Vec::new());"),
    ("drop-all-authorized-rows", "feature-completeness", VISIBILITY, "disclose_reversed_rows",
     "\n    result", "\n    Vec::new()"),
    ("return-payload-to-population", "information-flow", VISIBILITY, "disclose",
     "(Presentation::Withhold, _) => Some(Disclosure::Withheld(identity)),",
     "(Presentation::Withhold, Some(m)) => Some(Disclosure::Projected(identity, value, m)),"),
    ("erase-authorized-payload", "feature-completeness", VISIBILITY, "disclose",
     "Some(Disclosure::Projected(identity, value, m))", "Some(Disclosure::Withheld(identity))"),
    ("expose-held-identity", "information-flow", VISIBILITY, "disclose",
     "Some(Disclosure::Quarantined)", "Some(Disclosure::Withheld(identity))"),
    ("replace-without-increment", "information-flow", STORE, "slot_count_after",
     "count.checked_add(1_i64)", "Some(count)"),
    ("count-twice-on-replacement", "information-flow", STORE, "slot_count_after",
     "(true, true) | (false, false) => Some(count)", "(true, true) | (false, false) => count.checked_add(1_i64)"),
    ("keep-last-removed-label", "information-flow", STORE, "slot_count_after",
     "count.checked_sub(1_i64)", "Some(count)"),
    ("ignore-slot-revision", "information-flow", STORE, "slot_count_after",
     "recorded != expected", "false"),
    ("allow-slot-underflow", "information-flow", STORE, "slot_count_after",
     "(was_present && count == 0)", "false"),
    ("accept-new-sparse-row", "information-flow", STORE, "legacy_sparse_allowed",
     "&& commit_seq <= adopted_through", "&& commit_seq <= current_seq"),
    ("substitute-snapshot", "information-flow", STORE, "bind_snapshot",
     "same_fact(requested, marked)", "true"),
    ("ignore-fact-commitment", "information-flow", STORE, "bind_snapshot",
     "same_fact(requested, fact)", "true"),
    ("swap-marking-world", "information-flow", STORE, "same_fact",
     "requested.world == stored.world", "true"),
    ("swap-marking-type", "information-flow", STORE, "same_fact",
     "requested.object_type == stored.object_type", "true"),
    ("swap-marking-id", "information-flow", STORE, "same_fact",
     "requested.id == stored.id", "true"),
    ("swap-marking-revision", "information-flow", STORE, "same_fact",
     "requested.version == stored.version", "true"),
    ("deny-matching-facts", "feature-completeness", STORE, "same_fact",
     "requested.version > 0", "false"),
    ("substitute-migration-table", "information-flow", STORE, "same_migrated_column",
     "table == stored_table", "true"),
    ("substitute-migration-column", "information-flow", STORE, "same_migrated_column",
     "column == stored_column", "true"),
    ("reverse-migration-types", "execution-refinement", STORE, "same_migrated_column",
     "if numeric", "if !numeric"),
    ("ignore-live-scope", "information-flow", STORE, "same_live_record",
     "scope == stored_scope", "true"),
    ("ignore-marking-subject", "information-flow", STORE, "same_slot",
     "subject == slot_subject", "true"),
    ("reuse-another-record", "information-flow", VOUCH, "admits",
     "same_commitment(self.commitment, stored)", "true"),
    ("reuse-after-a-change", "information-flow", VOUCH, "admits",
     "same_commitment(live, stored)", "true"),
    ("never-reuse-a-proof", "progress", VOUCH, "admits",
     "same_commitment(self.commitment, stored)", "false"),
    ("vouch-for-an-unreceipted-value", "information-flow", VOUCH, "by_receipt",
     "same_commitment(stored.commitment, receipted.commitment)", "true"),
    ("vouch-for-another-version", "information-flow", VOUCH, "by_receipt",
     "stored.version == receipted.version", "true"),
    ("vouch-for-another-id", "information-flow", VOUCH, "by_receipt",
     "stored.id == receipted.id", "true"),
    ("count-a-hidden-group", "information-flow", COUNTS, "with_group",
     "if group.permitted {", "if true {"),
    ("skip-a-permitted-group", "feature-completeness", COUNTS, "with_group",
     "if group.permitted {", "if false {"),
    ("keep-a-record-that-left", "information-flow", COUNTS, "count_after_write",
     "(true, false) => count.checked_sub(1),", "(true, false) => Some(count),"),
    ("miss-a-record-that-came", "feature-completeness", COUNTS, "count_after_write",
     "(false, true) => count.checked_add(1),", "(false, true) => Some(count),"),
    ("serve-a-count-from-another-commit", "information-flow", COUNTS, "counted_now",
     "kept.commit == now.commit", "true"),
    ("serve-a-count-from-other-definitions", "information-flow", COUNTS, "counted_now",
     "(Some(kept), Some(now)) => kept == now,", "(Some(_), Some(_)) => true,"),
    ("skip-a-commit", "information-flow", COUNTS, "counted_after_commit",
     "kept.commit.checked_add(1)", "kept.commit.checked_add(2)"),
    ("accept-another-version", "information-flow", STORE, "accept_slot",
     "if version != self.version", "if false"),
    ("accept-excess-slots", "information-flow", STORE, "accept_slot",
     "None => None,", "None => Some(self),"),
    ("accept-missing-slots", "information-flow", STORE, "is_complete",
     "self.remaining == 0", "true"),
    ("accept-masked-index-field", "information-flow", SEARCH, "decide_field",
     "if restricted {", "if false {"),
    ("accept-stale-index-field", "information-flow", SEARCH, "decide_field",
     "else if matches_current {", "else if true {"),
    ("discard-visible-index-field", "feature-completeness", SEARCH, "decide_field",
     "else if matches_current {", "else if false {"),
    ("accept-stale-projection", "information-flow", SEARCH, "projected_fields_valid",
     "FieldDecision::RejectDocument => return false,", "FieldDecision::RejectDocument => return true,"),
    ("accept-empty-projection", "feature-completeness", SEARCH, "projected_fields_valid",
     "\n    has_visible_text", "\n    true"),
    ("revive-deleted-version", "execution-refinement", REVISION, "selects_live_revision", "candidate.version <= deleted", "candidate.version < deleted"),
    ("ignore-deletion", "execution-refinement", REVISION, "selects_live_revision", "candidate.version <= deleted", "false"),
    ("lose-first-live-entry", "feature-completeness", REVISION, "selects_live_revision", "return true;", "return false;"),
    ("prefer-stale-document", "execution-refinement", REVISION, "selects_live_revision", "candidate.version > old.version", "candidate.version < old.version"),
    ("prefer-stale-commit", "execution-refinement", REVISION, "selects_live_revision", "candidate.commit_seq > old.commit_seq", "candidate.commit_seq < old.commit_seq"),
    ("prefer-earlier-segment", "execution-refinement", REVISION, "selects_live_revision", "candidate.segment_idx > old.segment_idx", "candidate.segment_idx < old.segment_idx"),
    ("prefer-earlier-document", "execution-refinement", REVISION, "selects_live_revision", "candidate.doc_id > old.doc_id", "candidate.doc_id < old.doc_id"),
    ("authorize-other-segment", "information-flow", SEARCH, "matches_document_binding", "bound.segment_idx == actual.segment_idx", "true"),
    ("authorize-other-document", "information-flow", SEARCH, "matches_document_binding", "bound.doc_id == actual.doc_id", "true"),
    ("authorize-other-version", "information-flow", SEARCH, "matches_document_binding", "bound.version == actual.version", "true"),
    ("authorize-unbound-search", "information-flow", SEARCH, "matches_document_binding", "None => false", "None => true"),
    ("omit-index-version-check", "information-flow", SEARCH, "include_bound_document", "&& matches_document_binding(expected, actual)", "&& true"),
    ("omit-search-disclosure", "information-flow", SEARCH, "include_bound_document", "include_document(access, predicate_visible, fieldwise)", "true"),
    ("ignore-hidden-filter", "information-flow", SEARCH, "include_document",
     "if !predicate_visible {", "if false {"),
    ("rank-hidden-field", "information-flow", SEARCH, "include_document",
     "Access::Limited => fieldwise", "Access::Limited => true"),
    ("deny-every-read", "feature-completeness", VISIBILITY, "decide",
     "(Grant::Values, false) => Presentation::Project", "(Grant::Values, false) => Presentation::Omit"),
    ("match-open-endpoint", "execution-refinement", "crates/norn-match/src/soundness.rs",
     "intervals_overlap", "\n    a.0 <= b.1 && b.0 <= a.1", "\n    a.0 < b.1 && b.0 <= a.1"),
    ("match-overdraw-expansions", "progress", "crates/norn-match/src/soundness.rs",
     "reserve_expansion", "if used >= limit {", "if used > limit {"),
    ("reuse-exhausted-fuel", "progress", FUEL, "charge",
     "if !self.exhausted && needed <= self.limit", "if needed <= self.limit"),
    ("stop-search-on-tied-bound", "feature-completeness", SEARCH, "scan_complete",
     "Some(score) => scores_below(bound, score),", "Some(score) => !scores_below(score, bound),"),
    ("reject-valid-packed-state", "feature-completeness", PACKED, "pack",
     "Ok(out)", "Err(frames.len())"),
    ("pack-unknown-name-as-first", "admission-soundness", PACKED, "encode_value",
     "            None\n        }\n        _ => None,", "            Some(0)\n        }\n        _ => None,"),
    ("pack-outside-integer-range", "admission-soundness", PACKED, "encode_value",
     "if number < *lo || number > *hi {", "if number < *lo {"),
    ("shift-second-word-by-one", "execution-refinement", PACKED, "write_bits",
     "let high_shift = 64_u32.saturating_sub(shift);", "let high_shift = 63_u32.saturating_sub(shift);"),
    ("admit-state-past-budget", "progress", PACKED, "reserve_state", "if held >= limit {", "if held > limit {"),
    ("merge-states-on-hash", "execution-refinement", PACKED, "same_state", "same_words(stored, words)", "true"),
    ("accept-engine-downgrade", "admission-soundness", LIMITS_CORE, "order_engine_storage",
     "if cell > engine.reads_through {", "if false {"),
    ("accept-unsupported-engine-upgrade", "admission-soundness", LIMITS_CORE, "order_engine_storage",
     "if cell < engine.upgrades_from {", "if false {"),
    ("accept-unknown-stamp-format", "admission-soundness", LIMITS_CORE, "admit_engine_release",
     'if format != "norn.cell.engine/1" || storage == 0_u32 {', "if storage == 0_u32 {"),
    ("exceed-envelope-output-bytes", "execution-refinement", LIMITS_CORE, "check_envelope_bound",
     "if serialized_bytes > max_output_bytes {", "if false {"),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def mutate_body(source, function, before, after):
    matches = list(re.finditer(rf"\bfn {re.escape(function)}(?:<[^>\n]+>)?\(", source))
    if len(matches) != 1 or before == after:
        raise ValueError(f"{function}: expected one executable function and a nontrivial change")
    start = matches[0].start()
    indent = re.match(r"[ \t]*", source[source.rfind("\n", 0, start) + 1:start]).group()
    end = source.index("\n" + indent + "}", start)
    body = source[start:end]
    if body.count(before) != 1:
        raise ValueError(f"{function}: mutation site changed")
    result = source[:start] + body.replace(before, after) + source[end:]
    return result, start


def mutate(source, function, before, after):
    result, start = mutate_body(source, function, before, after)
    contract = source.rindex("#[cfg_attr(verus_keep_ghost, verus_spec(", 0, start)
    lines = range(source.count("\n", 0, contract) + 1, source.count("\n", 0, start) + 2)
    return result, lines


MATCH_FAULTS = {
    "drop-default": (
        "compile", "compile_match", "(0..matrix.rows.len()).collect()",
        "(0..matrix.rows.len()).filter(|&i| matrix.rows.get(i) != Some(&matrix.full())).collect()",
        "interval_default", "wrong route for",
    ),
    "invert-bool": (
        "compile", "split", "targets.get_mut(idx)",
        "targets.get_mut(if dom_len == 2 { idx ^ 1 } else { idx })",
        "enum_routing", "wrong route for",
    ),
    "last-match": (
        "compile", "compile_match", "(0..matrix.rows.len()).collect()",
        "(0..matrix.rows.len()).rev().collect()",
        "priority", "wrong route for",
    ),
    "hide-gap": (
        "analyze", "missing", "if found.is_empty()", "if found.len() <= 1",
        "missing_variant", "missing variant omitted",
    ),
    "skip-shadow": (
        "analyze", "overlaps", ".skip(at.saturating_add(1))", ".skip(at.saturating_add(2))",
        "priority", "shadowed arm omitted",
    ),
}


MATCH_ROOT = ROOT / "crates/norn-match"


def match_material():
    source = MATCH_ROOT / "src"
    inputs = {path.name: sha(path.read_bytes()) for path in sorted(source.glob("*.rs"))}
    inputs["tests/soundness.rs"] = sha((MATCH_ROOT / "tests/soundness.rs").read_bytes())
    mutants, rejected = {}, {}
    for name, (module, fn, before, after, test, reason) in MATCH_FAULTS.items():
        path = source / (module + ".rs")
        changed, _ = mutate_body(path.read_text(), fn, before, after)
        mutants[name] = (path.name, changed, test, reason)
        rejected[name] = {"mutant_sha256": sha(changed.encode()), "test": test, "failure": reason}
    example, = re.findall(r'```compile_fail,E0451\n(.*?)\n```', (source / "compile.rs").read_text(), re.S)
    if example.count("let forged = CompiledMatch { root: u32::MAX, ..seed };") != 1:
        raise ValueError("missing private-constructor control")
    rejected["forge-root"] = {"mutant_sha256": sha(example.encode()), "failure": "E0451"}
    return {"inputs": inputs, "rejected_mutants": rejected}, mutants, example


def match_artifacts(output):
    libraries = {}
    directories = set()
    for line in output.splitlines():
        record = json.loads(line)
        if record["reason"] != "compiler-artifact":
            continue
        name = record["target"]["name"]
        for filename in record["filenames"]:
            path = Path(filename)
            if path.suffix not in {".rlib", ".rmeta", ".so"}:
                continue
            directories.add(path.parent)
            if (path.parent / "deps").is_dir():
                directories.add(path.parent / "deps")
            if name in {"norn_ir", "norn_match"} and path.suffix == ".rlib":
                if name in libraries and not libraries[name].samefile(path):
                    raise ValueError(f"ambiguous {name} artifacts: {libraries[name]}, {path}")
                libraries[name] = path.resolve(strict=True)
    if set(libraries) != {"norn_ir", "norn_match"}:
        raise ValueError(f"missing Cargo library artifacts: {libraries}")
    search = [arg for directory in sorted(directories) for arg in ("-L", f"dependency={directory}")]
    print(f"match artifacts: {libraries}, search: {search}", file=sys.stderr)
    return libraries, search


def check_match(work):
    evidence, mutants, example = match_material()
    work.mkdir()
    target = work / "target"
    cargo = ["cargo", "build", "--lib", "--locked", "--target-dir", str(target),
             "--message-format=json-render-diagnostics", "-p", "norn-ir", "-p", "norn-match"]
    build = subprocess.run(cargo, cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE, timeout=600)
    libraries, search = match_artifacts(build.stdout)
    common = ["rustc", "--edition=2024", *search, "--extern", f"norn_ir={libraries['norn_ir']}"]
    test = MATCH_ROOT / "tests/soundness.rs"

    def exercise(folder, library, *args):
        library = library.resolve(strict=True)
        binary = folder / "witnesses"
        subprocess.run([*common, "--test", str(test), "--extern", f"norn_match={library}",
                        "-o", str(binary)], cwd=folder, check=True, stdout=sys.stderr, timeout=120)
        return subprocess.run([str(binary), *args], cwd=folder, text=True, timeout=60,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    clean = libraries["norn_match"]
    baseline = exercise(work, clean)
    if baseline.returncode or "4 passed; 0 failed" not in baseline.stdout:
        raise ValueError(f"expected all four baseline tests\n{baseline.stdout}")
    print(baseline.stdout, file=sys.stderr)
    doc = subprocess.run(["cargo", "test", "--locked", "--target-dir", str(target), "-p", "norn-match",
                          "--doc", "CompiledMatch"], cwd=ROOT, text=True, timeout=600,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if doc.returncode or "1 passed; 0 failed" not in doc.stdout:
        raise ValueError(f"expected CompiledMatch compile-fail doctest\n{doc.stdout}")
    probe = subprocess.run([*common, "--crate-type=lib", "--extern", f"norn_match={clean}", "-"],
                           cwd=work, input=example, text=True, capture_output=True, timeout=60)
    if probe.returncode != 1 or re.findall(r"^error\[(E\d+)\]", probe.stderr, re.M) != ["E0451"]:
        raise ValueError(f"expected private field rejection\n{probe.stderr}")
    print("rejected forge-root with E0451", file=sys.stderr)
    for name, (filename, changed, case, reason) in mutants.items():
        folder = shutil.copytree(MATCH_ROOT / "src", work / name)
        (folder / filename).write_text(changed)
        library = folder / "libnorn_match.rlib"
        subprocess.run([*common, "--crate-name=norn_match", "--crate-type=rlib", "lib.rs",
                        "-o", str(library)], cwd=folder, check=True, stdout=sys.stderr, timeout=120)
        result = exercise(folder, library, "--exact", case)
        if (result.returncode != 101 or reason not in result.stdout
                or "0 passed; 1 failed" not in result.stdout):
            raise ValueError(f"{name}: expected {case} assertion failure\n{result.stdout}")
        print(f"rejected {name} by {case}", file=sys.stderr)
    return evidence


SUITES = {
    "packed": (("-p", "norn-tests-core", "--test", "suites"), "norn_mc::", "crates/norn-mc/tests/suites.rs"),
    "search": (("-p", "norn-cell", "--lib"), "search::tests::", "crates/norn-cell/src/search/tests.rs"),
}
EVOLUTION_ENGINE_SUITES = {
    "cell_engine_release": (("-p", "norn-cell", "--lib"), "engine_release::tests::", "crates/norn-cell/src/engine_release.rs"),
    "evolution_bounds": (("-p", "norn-kernel", "--lib"), "limits::tests::", "crates/norn-kernel/src/limits.rs"),
}
EVOLUTION_CLI_SUITES = {
    "pack_lock": (("-p", "norn-cli", "--bin", "norn"), "pack_lock::tests::", "crates/norn-cli/src/pack_lock/tests.rs"),
}
SCORING = "crates/norn-cell/src/search/scoring.rs"
SEGMENTS = "crates/norn-cell/src/search/store.rs"
CELL_ENGINE_RELEASE = "crates/norn-cell/src/engine_release.rs"
KERNEL_LIMITS = "crates/norn-kernel/src/limits.rs"
PACK_LOCK_STORE = "crates/norn-cli/src/pack_lock/store.rs"
PACK_LOCK_MOD = "crates/norn-cli/src/pack_lock/mod.rs"
ENGINE_RUNTIME = {
    "write-fields-in-sequence": (
        "packed", "packed_swap_reads_the_old_state", "a write read an earlier write of the same step",
        (("crates/norn-mc/src/state.rs", "values.push(compute(action.action, write, &next)?);",
          "let value = compute(action.action, write, &next)?;\n"
          "        if let Some(instance) = next.instance_mut(write.object) {\n"
          "            instance.fields.insert(write.property.clone(), value.clone());\n"
          "        }\n"
          "        values.push(value);"),)),
    "unencodable-successor": (
        "packed", "packed_swap_reads_the_old_state", 'Invalid("one is outside its state layout")',
        (("crates/norn-mc/src/state.rs", "Some(instance) if write.domain.admits(&value) => {",
          "Some(instance) if write.domain.admits(&value) => { instance.clock = u32::MAX;"),)),
    "drop-frontier-at-budget": (
        "packed", "packed_budget_keeps_the_frontier", "a frontier state was dropped",
        (("crates/norn-mc/src/explore.rs", "return Ok(Some(Explored::Budget));", "continue;"),)),
    "count-undisclosed-documents": (
        "search", "search_totals_count_only_disclosed_documents", "the total counted an undisclosed document",
        ((SCORING, "let total_hits = u64::try_from(candidates.len()).unwrap_or(u64::MAX);",
          "let total_hits = term_summaries.iter().flatten().map(|(_, block)| block.doc_ids.len()).sum::<usize>();\n"
          "        let total_hits = u64::try_from(total_hits).unwrap_or(u64::MAX);"),)),
    "match-withheld-field": (
        "search", "search_never_matches_a_withheld_field", "a withheld field decided a match",
        ((SCORING, "if !visibility.permits_field(object_type, object_id, field) {",
          "if !visibility.permits_field(object_type, object_id, field) && value.is_empty() {"),)),
    "return-deleted-document": (
        "search", "cold_restart_with_wiped_cache_preserves_governed_hits_and_tombstones",
        "tombstoned d2 excluded, d1 deduplicated",
        ((SCORING, "tombstones.get(&key).copied()", "tombstones.get(&key).copied().filter(|_| false)"),)),
    "share-cache-across-scopes": (
        "search", "search_scopes_do_not_share_cached_blocks", "reused a block from another scope",
        ((SEGMENTS, 'let key = format!("{object_path}@{start}..{end}:{expected_sha256}");',
          'let key = format!("{}@{start}..{end}:{expected_sha256}", object_path.rsplit(\'/\').next().unwrap_or(object_path));'),)),
    "accept-unverified-cache-bytes": (
        "search", "corrupt_disk_cache_is_rejected_without_promoting_to_memory",
        "tampered disk file must fail verification",
        ((SEGMENTS, "        if actual != expected_sha256 {\n            if let Err(_err)",
          "        if actual != expected_sha256 && bytes.is_empty() {\n            if let Err(_err)"),)),
}
EVOLUTION_ENGINE_RUNTIME = {
    "cell-engine-release-skip-downgrade-gate": (
        "cell_engine_release", "engine_release_admit_and_export_delegate_to_verified_kernel_gate",
        "export admit must refuse engine downgrade",
        ((CELL_ENGINE_RELEASE,
          "let admitted = AdmittedEngineRelease::order(cell, to_window(engine))",
          "let effective = if cell > engine.reads_through { engine.storage } else { cell };\n"
          "    let admitted = AdmittedEngineRelease::order(effective, to_window(engine))"),)),
    "cell-engine-release-skip-stamp-format-gate": (
        "cell_engine_release", "engine_release_admit_and_export_delegate_to_verified_kernel_gate",
        "store open must refuse unknown stamp format",
        ((CELL_ENGINE_RELEASE,
          "format: &s.format,",
          "format: STAMP_FORMAT,"),)),
    "kernel-admitted-release-skip-downgrade-check": (
        "evolution_bounds", "admitted_engine_release_agrees_with_window_order",
        "engine downgrade must be refused",
        ((KERNEL_LIMITS,
          "match order_engine_storage(cell, engine.to_core()) {",
          "let effective = if cell > engine.reads_through { engine.storage } else { cell };\n"
          "        match order_engine_storage(effective, engine.to_core()) {"),)),
    "kernel-envelope-bytes-skip-core-bound": (
        "evolution_bounds", "envelope_bytes_and_slice_meter_enforce_bounds_and_sticky_refusal",
        "oversized envelope must be refused",
        ((KERNEL_LIMITS,
          "match check_envelope_bound(limits.max_output_bytes, serialized_bytes) {",
          "match check_envelope_bound(u64::MAX, serialized_bytes) {"),)),
}
EVOLUTION_CLI_RUNTIME = {
    "pack-lock-skip-format-check": (
        "pack_lock", "compatible_source_bundle_enforces_format_and_pack_receipt",
        "upgraded pack lock format must be refused",
        ((PACK_LOCK_STORE,
          "if expected_format != LOCK_FORMAT {\n"
          "            return Err(format!(\n"
          "                \"{LOCK_FILE}: expected format `{expected_format}`, active format is `{LOCK_FORMAT}`\"\n"
          "            ));\n"
          "        }",
          "let _ = expected_format;"),)),
    "pack-lock-skip-pack-receipt-digest-check": (
        "pack_lock", "compatible_source_bundle_enforces_format_and_pack_receipt",
        "drifted pack entry digest must be refused",
        ((PACK_LOCK_STORE,
          "if actual != expected_entry_digest {\n"
          "            return Err(format!(\n"
          "                \"{LOCK_FILE}: pack `{pack}` digest `{actual}` does not match receipt digest `{expected_entry_digest}`\"\n"
          "            ));\n"
          "        }",
          "let _ = (actual, expected_entry_digest);"),)),
    "pack-lock-skip-apply-receipt-revalidation": (
        "pack_lock", "compatible_source_bundle_enforces_format_and_pack_receipt",
        "apply must verify staged pack receipt format before writing files",
        ((PACK_LOCK_MOD,
          "let current_bundle = store::CompatibleSourceBundle::read_required(root, store::LOCK_FORMAT)?;\n"
          "    current_bundle.verify_pack_receipt(pack, &pending.lock_format, &pending.entry)?;\n"
          "    let staged = pending.staged_tree(root)?;\n"
          "    let local = root.read_tree(&entry.target)?;",
          "let staged = pending.staged_tree(root)?;\n"
          "    let local = root.read_tree(&entry.target)?;"),)),
    "pack-lock-skip-resume-receipt-revalidation": (
        "pack_lock", "compatible_source_bundle_enforces_format_and_pack_receipt",
        "resume must verify staged pack receipt format before updating lock",
        ((PACK_LOCK_MOD,
          "let current_bundle = store::CompatibleSourceBundle::read_required(root, store::LOCK_FORMAT)?;\n"
          "    current_bundle.verify_pack_receipt(pack, &pending.lock_format, &pending.entry)?;\n"
          "    let staged = pending.staged_tree(root)?;\n"
          "    if pending.installed.as_deref()",
          "let staged = pending.staged_tree(root)?;\n"
          "    if pending.installed.as_deref()"),)),
}


EVOLUTION_CLI_COMPILE_FAIL = (
    ("pack-lock-compile-fail-0-E0451", PACK_LOCK_MOD, "E0451",
     "\n#[cfg(test)]\n"
     "fn _pack_lock_compatible_source_bundle_privacy_probe() -> store::CompatibleSourceBundle {\n"
     "    store::CompatibleSourceBundle {\n"
     "        format: store::LOCK_FORMAT,\n"
     "        entry_digests: std::collections::BTreeMap::<String, String>::new(),\n"
     "        sources: Vec::<PathBuf>::new(),\n"
     "    }\n"
     "}\n"),
    ("pack-lock-compile-fail-1-E0616", PACK_LOCK_MOD, "E0616",
     "\n#[cfg(test)]\n"
     "fn _pack_lock_compatible_source_bundle_field_privacy_probe(\n"
     "    bundle: &store::CompatibleSourceBundle,\n"
     ") -> usize {\n"
     "    bundle.entry_digests.len()\n"
     "}\n"),
)


def evolution_compile_fail_examples():
    examples = re.findall(r"```compile_fail,(E\d+)\n(.*?)\n```", (ROOT / KERNEL_LIMITS).read_text(), re.S)
    expected_codes = ["E0451", "E0616", "E0451", "E0616"]
    if [code for code, _ in examples] != expected_codes:
        raise ValueError(f"incomplete evolution compile_fail controls: {[code for code, _ in examples]}")
    return examples


def resolve_norn_kernel_library(stdout):
    library = None
    directories = set()
    for line in stdout.splitlines():
        record = json.loads(line)
        if record.get("reason") != "compiler-artifact":
            continue
        for filename in record["filenames"]:
            path = Path(filename)
            if path.suffix not in {".rlib", ".rmeta", ".so"}:
                continue
            directories.add(path.parent)
            if (path.parent / "deps").is_dir():
                directories.add(path.parent / "deps")
            if record["target"]["name"] in {"norn-kernel", "norn_kernel"} and path.suffix == ".rlib":
                if library is not None and not library.samefile(path):
                    raise ValueError(f"ambiguous norn_kernel artifacts: {library}, {path}")
                library = path.resolve(strict=True)
    if library is None:
        raise ValueError("missing norn_kernel rlib artifact")
    search = [arg for directory in sorted(directories) for arg in ("-L", f"dependency={directory}")]
    return library, search


def runtime_material():
    paths = {source for _, _, source in SUITES.values()}
    mutants, rejected = {}, {}
    for name, (suite, test, failure, edits) in ENGINE_RUNTIME.items():
        changed_files = {}
        for path, before, after in edits:
            source = changed_files.get(path) or (ROOT / path).read_text()
            if source.count(before) != 1 or before == after:
                raise ValueError(f"{name}: mutation site changed")
            changed_files[path] = source.replace(before, after)
        paths.update(changed_files)
        mutants[name] = changed_files
        rejected[name] = {"test": SUITES[suite][1] + test, "failure": failure,
                          "mutant_sha256": {path: sha(text.encode()) for path, text in sorted(changed_files.items())}}
    return {"inputs_sha256": {path: sha((ROOT / path).read_bytes()) for path in sorted(paths)},
            "rejected_mutants": rejected}, mutants


def _evolution_suite_material(suites, runtime_specs):
    paths = {source for _, _, source in suites.values()}
    mutants, rejected = {}, {}
    for name, (suite, test, failure, edits) in runtime_specs.items():
        changed_files = {}
        for path, before, after in edits:
            source = changed_files.get(path) or (ROOT / path).read_text()
            if source.count(before) != 1 or before == after:
                raise ValueError(f"{name}: mutation site changed")
            changed_files[path] = source.replace(before, after)
        paths.update(changed_files)
        mutants[name] = changed_files
        rejected[name] = {"test": suites[suite][1] + test, "failure": failure,
                          "mutant_sha256": {path: sha(text.encode()) for path, text in sorted(changed_files.items())}}
    return paths, mutants, rejected


def evolution_engine_runtime_material():
    paths, mutants, rejected = _evolution_suite_material(EVOLUTION_ENGINE_SUITES, EVOLUTION_ENGINE_RUNTIME)
    paths.add(KERNEL_LIMITS)
    for idx, (code, example) in enumerate(evolution_compile_fail_examples()):
        rejected[f"evolution-compile-fail-{idx}-{code}"] = {
            "mutant_sha256": sha(example.encode()),
            "failure": code,
        }
    return {"inputs_sha256": {path: sha((ROOT / path).read_bytes()) for path in sorted(paths)},
            "rejected_mutants": rejected}, mutants


def evolution_cli_runtime_material():
    paths, mutants, rejected = _evolution_suite_material(EVOLUTION_CLI_SUITES, EVOLUTION_CLI_RUNTIME)
    for name, path, code, snippet in EVOLUTION_CLI_COMPILE_FAIL:
        paths.add(path)
        rejected[name] = {
            "mutant_sha256": sha(((ROOT / path).read_text() + snippet).encode()),
            "failure": code,
        }
    return {"inputs_sha256": {path: sha((ROOT / path).read_bytes()) for path in sorted(paths)},
            "rejected_mutants": rejected}, mutants


RUNTIME_PROFILE = "dev"
EVOLUTION_ENGINE_PROFILE = "dev"
EVOLUTION_CLI_PROFILE = None


def _cargo_test_command(cargo_args, target_dir, *, profile=None, tests=None, no_run=False):
    cmd = ["cargo", "test"]
    if profile is not None:
        cmd.extend(["--profile", profile])
    if no_run:
        cmd.append("--no-run")
    cmd.extend(["--locked", *cargo_args, "--target-dir", str(target_dir)])
    if tests is not None:
        cmd.extend(["--", "--exact", *tests])
    return cmd


def check_runtime(work):
    material, mutants = runtime_material()
    work.mkdir(parents=True)
    subprocess.run(["git", "checkout-index", "--all", "--prefix", f"{work}/"], cwd=ROOT, check=True)
    for path, digest in material["inputs_sha256"].items():
        if sha((work / path).read_bytes()) != digest:
            raise ValueError(f"changed runtime input {path}")
    env = {
        **os.environ,
        "CARGO_INCREMENTAL": "1",
        "CARGO_PROFILE_DEV_DEBUG": "0",
        "CARGO_PROFILE_TEST_DEBUG": "0",
    }

    def cargo(suite, tests=None, *, no_run=False):
        return subprocess.run(
            _cargo_test_command(
                SUITES[suite][0],
                work / "target",
                profile=RUNTIME_PROFILE,
                tests=tests,
                no_run=no_run,
            ),
            cwd=work, env=env, text=True, capture_output=True, timeout=1800,
        )

    for suite, (cargo_args, prefix, _) in SUITES.items():
        tests = sorted({prefix + test for owner, test, *_ in ENGINE_RUNTIME.values() if owner == suite})
        build_started = time.monotonic()
        build = cargo(suite, no_run=True)
        build_elapsed = time.monotonic() - build_started
        if build.returncode:
            raise ValueError(f"{suite}: clean engine build did not succeed\n{build.stdout}{build.stderr}")
        test_started = time.monotonic()
        clean = cargo(suite, tests)
        test_elapsed = time.monotonic() - test_started
        if clean.returncode or f"test result: ok. {len(tests)} passed; 0 failed;" not in clean.stdout:
            raise ValueError(f"{suite}: clean engine did not pass\n{clean.stdout}{clean.stderr}")
        print(
            f"runtime clean {suite} ({cargo_args[1]}): build={build_elapsed:.1f}s test={test_elapsed:.1f}s",
            file=sys.stderr,
        )
    for name, changed_files in mutants.items():
        test, failure = (material["rejected_mutants"][name][key] for key in ("test", "failure"))
        try:
            for path, text in changed_files.items():
                (work / path).write_text(text)
            result = cargo(ENGINE_RUNTIME[name][0], [test])
        finally:
            for path in changed_files:
                (work / path).write_bytes((ROOT / path).read_bytes())
        if (result.returncode != 101 or failure not in result.stdout
                or f"test {test} ... FAILED" not in result.stdout or "0 passed; 1 failed;" not in result.stdout):
            raise ValueError(f"{name}: expected {test} to reject this change\n{result.stdout}{result.stderr}")
        print(f"rejected {name} in {test}", file=sys.stderr)
    return material


def _prepare_evolution_worktree(work, material):
    work.mkdir(parents=True)
    subprocess.run(["git", "checkout-index", "--all", "--prefix", f"{work}/"], cwd=ROOT, check=True)
    for path, digest in material["inputs_sha256"].items():
        if sha((work / path).read_bytes()) != digest:
            raise ValueError(f"changed evolution runtime input {path}")
    return {
        **os.environ,
        "CARGO_INCREMENTAL": "1",
        "CARGO_PROFILE_DEV_DEBUG": "0",
        "CARGO_PROFILE_TEST_DEBUG": "0",
    }


def _run_evolution_clean_and_mutants(
    work, env, suites, runtime_specs, material, mutants, after_clean, *, profile=None,
):
    def cargo(suite, tests=None, *, no_run=False):
        return subprocess.run(
            _cargo_test_command(
                suites[suite][0],
                work / "target",
                profile=profile,
                tests=tests,
                no_run=no_run,
            ),
            cwd=work, env=env, text=True, capture_output=True, timeout=1800,
        )

    for suite, (cargo_args, prefix, _) in suites.items():
        tests = sorted({prefix + test for owner, test, *_ in runtime_specs.values() if owner == suite})
        build_started = time.monotonic()
        build = cargo(suite, no_run=True)
        build_elapsed = time.monotonic() - build_started
        if build.returncode:
            raise ValueError(f"{suite}: clean evolution build did not succeed\n{build.stdout}{build.stderr}")
        test_started = time.monotonic()
        clean = cargo(suite, tests)
        test_elapsed = time.monotonic() - test_started
        if clean.returncode or f"test result: ok. {len(tests)} passed; 0 failed;" not in clean.stdout:
            raise ValueError(f"{suite}: clean evolution runtime did not pass\n{clean.stdout}{clean.stderr}")
        print(
            f"evolution clean {suite} ({cargo_args[1]}): build={build_elapsed:.1f}s test={test_elapsed:.1f}s",
            file=sys.stderr,
        )
    after_clean()
    for name, changed_files in mutants.items():
        test, failure = (material["rejected_mutants"][name][key] for key in ("test", "failure"))
        try:
            for path, text in changed_files.items():
                (work / path).write_text(text)
            result = cargo(runtime_specs[name][0], [test])
        finally:
            for path in changed_files:
                (work / path).write_bytes((ROOT / path).read_bytes())
        if (result.returncode != 101 or failure not in result.stdout
                or f"test {test} ... FAILED" not in result.stdout or "0 passed; 1 failed;" not in result.stdout):
            raise ValueError(f"{name}: expected {test} to reject this change\n{result.stdout}{result.stderr}")
        print(f"rejected {name} in {test}", file=sys.stderr)
    return material


def check_evolution_engine_runtime(work):
    material, mutants = evolution_engine_runtime_material()
    compile_fail_examples = evolution_compile_fail_examples()
    env = _prepare_evolution_worktree(work, material)

    def run_kernel_compile_fail():
        doc = subprocess.run(
            ["cargo", "test", "--profile", EVOLUTION_ENGINE_PROFILE, "--locked", "-p", "norn-kernel",
             "--doc", "limits::", "--target-dir", str(work / "target")],
            cwd=work, env=env, text=True, capture_output=True, timeout=1800,
        )
        if doc.returncode or f"test result: ok. {len(compile_fail_examples)} passed; 0 failed;" not in doc.stdout:
            raise ValueError(f"evolution limits compile-fail doctests failed\n{doc.stdout}{doc.stderr}")
        kernel_build = subprocess.run(
            ["cargo", "build", "--lib", "--locked", "-p", "norn-kernel", "--target-dir", str(work / "target"),
             "--message-format=json-render-diagnostics"],
            cwd=work, env=env, check=True, text=True, stdout=subprocess.PIPE, timeout=1800,
        )
        kernel_lib, kernel_search = resolve_norn_kernel_library(kernel_build.stdout)
        for idx, (code, example) in enumerate(compile_fail_examples):
            probe = subprocess.run(
                ["rustc", "--edition=2024", "--crate-type=lib", "--emit=metadata",
                 *kernel_search, "--extern", f"norn_kernel={kernel_lib}", "-"],
                input=example, cwd=work, text=True, capture_output=True, timeout=120,
            )
            if probe.returncode != 1 or re.findall(r"^error\[(E\d+)\]", probe.stderr, re.M) != [code]:
                raise ValueError(f"evolution-compile-fail-{idx}: expected only {code}\n{probe.stderr}")
            print(f"rejected evolution-compile-fail-{idx} with {code}", file=sys.stderr)

    return _run_evolution_clean_and_mutants(
        work, env, EVOLUTION_ENGINE_SUITES, EVOLUTION_ENGINE_RUNTIME, material, mutants,
        run_kernel_compile_fail, profile=EVOLUTION_ENGINE_PROFILE,
    )


def check_evolution_cli_runtime(work):
    material, mutants = evolution_cli_runtime_material()
    env = _prepare_evolution_worktree(work, material)

    def run_cli_compile_fail():
        for name, path, code, snippet in EVOLUTION_CLI_COMPILE_FAIL:
            try:
                (work / path).write_text((ROOT / path).read_text() + snippet)
                probe = subprocess.run(
                    ["cargo", "test", "--no-run", "--locked", "-p", "norn-cli", "--bin", "norn",
                     "--color=never", "--target-dir", str(work / "target")],
                    cwd=work, env=env, text=True, capture_output=True, timeout=1800,
                )
            finally:
                (work / path).write_bytes((ROOT / path).read_bytes())
            if probe.returncode != 101 or re.findall(r"^error\[(E\d+)\]", probe.stderr, re.M) != [code]:
                raise ValueError(f"{name}: expected only {code}\n{probe.stdout}{probe.stderr}")
            print(f"rejected {name} with {code}", file=sys.stderr)

    return _run_evolution_clean_and_mutants(
        work, env, EVOLUTION_CLI_SUITES, EVOLUTION_CLI_RUNTIME, material, mutants,
        run_cli_compile_fail, profile=EVOLUTION_CLI_PROFILE,
    )


MODEL = "verification/engine/checked_batch.rs"
CELL = "crates/norn-cell/src/"
DECISION = CELL + "store/decision.rs"
TEST = "suites::quantity_reservations::checked_batch_"
NAMES = ("atomicity", "exactly_once", "stale_cas", "multi_write", "retry", "chain")
FORMAL = {
    "rollback": ("atomicity", "(s, ResultCode::Failed)",
                 "(AbstractStore { records: staged, current_version: s.current_version, replay_log: s.replay_log }, ResultCode::Failed)"),
    "retry": ("exactly_once", "Route::Reuse(r) => (s, ResultCode::Replayed(r))",
              "Route::Reuse(r) => (apply_all(s, b), ResultCode::Replayed(r))"),
    "conflict": ("exactly_once", "Route::Conflict => (s, ResultCode::Conflict)",
                 "Route::Conflict => if prior.is_some() { (s, ResultCode::Replayed(s.replay_log[b.key].1)) } else { (s, ResultCode::Conflict) }"),
    "stale": ("stale_cas", "route(prior, b.digest, b.base, s.current_version)",
              "route(prior, b.digest, s.current_version, s.current_version)"),
}
CHECKED = CELL + "store/checked.rs"
GLUE = {
    "submission": ("unbound submission accepted", [
        (CHECKED, "proof.validate(submitted, base)?;", ""),
    ]),
    "receipt": ("wrong receipt accepted", [
        (CHECKED, "proof.check_receipt(body)?;", ""),
    ]),
    "internal": ("internal writes accepted", [
        (CHECKED, "retained || (!host && recordless)", "true"),
    ]),
    "operations": ("substituted writes accepted", [
        (CHECKED, "ops.writes == submitted.writes", "true"),
    ]),
    "snapshot": ("intervening commit ignored", [
        (CELL + "host.rs", "decision::fresh(self.base, base)", "decision::fresh(base, base)"),
    ]),
}
RUNTIME = {
    **GLUE,
    "rollback": ("partial write escaped", [
        (CELL + "write.rs", "let (ty, key) = write.target();\n            let derived:",
         'if written.len() == 1 { return Err(CellError::Engine("write fault".into())); }\n'
         '            let (ty, key) = write.target();\n            let derived:'),
        (CELL + "engine.rs", "tx.rollback().map_err(CellError::from)?;",
         "tx.commit().map_err(CellError::from)?;"),
    ]),
    "retry": ("retry changed store", [
        (CELL + "host.rs", "let linked = if matches!(outcome, CommitOutcome::Replayed(_)) {",
         """let linked = if matches!(outcome, CommitOutcome::Replayed(_)) {
                    let mut duplicate = commit;
                    for write in &mut duplicate.writes {
                        write.expected = version_of(&self.store.read(), &write.key).map_err(CommitError::Host)?;
                    }
                    self.commit_admitted(duplicate, CommitOptions::default())?;"""),
    ]),
    "conflict": ("wrong digest accepted", [
        (DECISION, "if recorded == incoming {", "if recorded == incoming || recorded != incoming {"),
    ]),
    "stale": ("stale overwrite accepted", [
        ("crates/norn-kernel/src/commit_versions.rs", "Ok(current) if current != expected",
         "Ok(current) if current != expected && current == expected"),
    ]),
}


def changed(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"mutation anchor drift: {old}")
    return source.replace(old, new)


def batch_material():
    paths = {CHECKED, CELL + "store.rs",
             "crates/norn-cell/tests/quantity_reservations.rs"}
    mutations, rejected = {}, {}
    for name, (reason, edits) in RUNTIME.items():
        changes = {path: changed((ROOT / path).read_text(), old, new) for path, old, new in edits}
        paths.update(changes)
        mutations[name] = changes
        rejected[name] = {"test": TEST + name, "failure": reason,
                          "mutants": {path: sha(text.encode()) for path, text in changes.items()}}
    examples = re.findall(r"```compile_fail,(E\d+)\n(.*?)\n```", (ROOT / CHECKED).read_text(), re.S)
    if [code for code, _ in examples] != ["E0451", "E0616"] or set(mutations) != set(FORMAL) | set(GLUE):
        raise ValueError("incomplete batch controls")
    for code, example in examples:
        rejected[code] = {"mutant_sha256": sha(example.encode()), "failure": code}
    return {"inputs": {path: sha((ROOT / path).read_bytes()) for path in sorted(paths)},
            "rejected_mutants": rejected}, mutations, examples


def resolve_norn_cell_library(stdout):
    library = None
    directories = set()
    for line in stdout.splitlines():
        record = json.loads(line)
        if record.get("reason") != "compiler-artifact":
            continue
        for filename in record["filenames"]:
            path = Path(filename)
            if path.suffix not in {".rlib", ".rmeta", ".so"}:
                continue
            directories.add(path.parent)
            if (path.parent / "deps").is_dir():
                directories.add(path.parent / "deps")
            if record["target"]["name"] in {"norn-cell", "norn_cell"} and path.suffix == ".rlib":
                if library is not None and not library.samefile(path):
                    raise ValueError(f"ambiguous norn_cell artifacts: {library}, {path}")
                library = path.resolve(strict=True)
    if library is None:
        raise ValueError("missing norn_cell rlib artifact")
    search = [arg for directory in sorted(directories) for arg in ("-L", f"dependency={directory}")]
    return library, search


def check_batch_runtime(work):
    evidence, mutations, examples = batch_material()
    work.mkdir()
    subprocess.run(["git", "checkout-index", "--all", "--prefix", str(work) + "/"], cwd=ROOT, check=True)
    for path, digest in evidence["inputs"].items():
        if sha((work / path).read_bytes()) != digest:
            raise ValueError(f"batch input drift: {path}")
    target = work / "target"
    env = {
        **os.environ,
        "CARGO_INCREMENTAL": "1",
        "CARGO_PROFILE_DEV_DEBUG": "0",
    }
    command = [
        "cargo", "test", "--profile", "dev", "--locked", "-p", "norn-cell",
        "--target-dir", str(target),
    ]
    for mode, pattern, count in [("--lib", TEST, 11), ("--doc", "CheckedBatch", 2)]:
        run = subprocess.run([*command, mode, pattern], cwd=work, env=env, text=True, stdout=subprocess.PIPE, timeout=1800)
        print(run.stdout, file=sys.stderr)
        if run.returncode or f"test result: ok. {count} passed;" not in run.stdout:
            raise ValueError(f"expected {count} passing tests for {pattern}")
    build = subprocess.run(
        ["cargo", "build", "--lib", "--locked", "-p", "norn-cell", "--target-dir", str(target),
         "--message-format=json-render-diagnostics"],
        cwd=work, env=env, check=True, text=True, stdout=subprocess.PIPE, timeout=1800,
    )
    library, search = resolve_norn_cell_library(build.stdout)
    for code, example in examples:
        probe = subprocess.run(["rustc", "--edition=2024", "--crate-type=lib", "--emit=metadata",
                                *search, "--extern", f"norn_cell={library}", "-"],
                               input=example, cwd=work, text=True, capture_output=True, timeout=120)
        if probe.returncode != 1 or re.findall(r"^error\[(E\d+)\]", probe.stderr, re.M) != [code]:
            raise ValueError(f"expected only {code}\n{probe.stderr}")
    for name, edits in mutations.items():
        message = RUNTIME[name][0]
        try:
            for path, data in edits.items():
                (work / path).write_text(data)
            run = subprocess.run([*command, "--lib", TEST + name, "--", "--exact"],
                                 cwd=work, env=env, text=True, capture_output=True, timeout=900)
            if (run.returncode != 101 or message not in run.stdout
                    or f"test {TEST}{name} ... FAILED" not in run.stdout
                    or "0 passed; 1 failed;" not in run.stdout):
                raise ValueError(run.stdout + run.stderr)
            print("rejected engine mutation", name, file=sys.stderr)
        finally:
            for path in edits:
                (work / path).write_bytes((ROOT / path).read_bytes())
    return evidence


def verify(file, work):
    result = subprocess.run(["verus", *FLAGS, str(file)], cwd=work, text=True,
                            capture_output=True, timeout=120)
    output = result.stdout + "\n" + result.stderr
    summaries = re.findall(r"(?m)^verification results:: (\d+) verified, (\d+) errors?$", output)
    return result.returncode, summaries, output


def fails_postcondition(output, file, lines):
    errors = re.findall(r"(?ms)^error(?:\[[^\]\n]*\])?: (.*?)(?=^(?:note|warning|error)(?:\[[^\]\n]*\])?: |\Z)", output)
    errors = [error for error in errors if not error.startswith("aborting due to ")]
    if not errors:
        return False
    for error in errors:
        if not error.startswith("postcondition not satisfied\n"):
            return False
        location = re.search(rf"(?m)^\s*-->\s+(?:.*[/\\])?{re.escape(file.name)}:(\d+):\d+", error)
        if not location or int(location[1]) not in lines:
            return False
    return True


def require_rejection(work, name, file, lines):
    status, summaries, output = verify(file, work)
    if (status != 1 or len(summaries) != 1 or int(summaries[0][1]) == 0
            or not fails_postcondition(output, file, lines)):
        raise ValueError(f"{name}: expected the named contract to reject this change\n{output}")
    print(f"rejected {name} in {file.name}", file=sys.stderr)


class ModelFault(NamedTuple):
    target: str
    before: str
    after: str


class Bridge(NamedTuple):
    path: str
    link: str
    files: tuple
    scope: str
    queries: dict
    assumptions: tuple
    open_steps: tuple


BRIDGES = {
    "versions": Bridge(
        VERSION_HANDOFF, "commit->durable", (HISTORY, REPLAY, CAS, COUNTER, VERSION_HANDOFF),
        "For complete supplied paths, the storage chain and commit key agree on the terminal type and preserve world and ID. With consistent parents, looking up that root again preserves the address, and addresses coincide exactly for intersecting paths in the same world with the same ID. When two strictly ordered type catalogs pass check_parent_compatibility, every surviving type keeps its ancestry, root definition, and resolved storage counter across the migration. The supplied source batch passes exactly when every path is complete and every captured version and optional same-key expectation matches the stored counter. Missing counters decode as zero and read errors refuse.",
        {"resolve_version_key": ("exec", {
            "substitute-counter-world": ("Some((row.world, root, id))", "Some((row.key.0, root, id))"),
            "swap-world-and-id": ("Some((row.world, root, id))", "Some((id, root, row.world))"),
            "query-declared-type": ("Some((row.world, root, id))", "Some((row.world, row.key.0, id))"),
            "drop-resolved-counter": ("Some((row.world, root, id))", "None"),
            "accept-unresolved-path": ("None => return None,\n        };\n        proof {",
                                       "None => return Some((row.world, row.key.0, row.key.1)),\n        };\n        proof {"),
        }),
         "counter_alias_exactly_when_paths_meet": ("proof", {}),
         "canonical_lookup_preserves_address": ("proof", {}),
         "compatible_migration_preserves_storage_counter": ("proof", {}),
         "admitted_migration_preserves_resolved_counter": ("exec", {
            "admit-incompatible-migration": (
                "ParentCompatibility::ParentChanged { .. }\n"
                "            | ParentCompatibility::MissingParent { .. }\n"
                "            | ParentCompatibility::UnorderedDefinitions => return None,",
                "ParentCompatibility::ParentChanged { .. }\n"
                "            | ParentCompatibility::MissingParent { .. }\n"
                "            | ParentCompatibility::UnorderedDefinitions => {\n"
                "                return Some((before.world, before.key.0, before.key.1));\n"
                "            },",
            ),
            "admit-unresolved-migrated-path": (
                "let after_key = match resolve_version_key(after) {\n"
                "            Some(key) => key,\n"
                "            None => return None,\n"
                "        };",
                "let after_key = match resolve_version_key(after) {\n"
                "            Some(key) => key,\n"
                "            None => return Some(before_key),\n"
                "        };",
            ),
            "return-migrated-leaf-type": ("Some(after_key)", "Some((after_key.0, after.key.0, after_key.2))"),
            "reject-admitted-migration": ("Some(after_key)", "None"),
         }),
         "read_for_publication": ("exec", {
            "reuse-unresolved-source": ("if resolve_version_key(row).is_none()", "if false"),
            "assume-captured-source-live": ("decode_high_water(raw, limit)", "Some(row.expected)"),
            "reuse-source-on-failure": ("Err(()) => None", "Err(()) => Some(row.expected)"),
            "discard-reused-source": ("Some(held) => Some(held)", "Some(_) => None"),
        }),
         "staged_version_matches": ("exec", {
            "skip-staged-comparison": ("matches!(compare_version((root, id), expected, observed), Ok(None))", "true"),
            "echo-expected-at-commit": ("Some(version) => Ok(version)", "Some(_) => Ok(expected)"),
            "invent-unstaged-conflict": ("None => return true,", "None => return false,"),
         }),
         "source_versions_permit_commit": ("exec", {
            "reject-current-version-batch": ("\n        true", "\n        false"),
            "accept-staged-source-conflict": ("if !staged_version_matches(&rows[j], limit) {\n                return false;",
                                               "if !staged_version_matches(&rows[j], limit) {\n                return true;"),
            "accept-unreadable-version-batch": ("return false;\n                },\n            };\n            sources.push",
                                                 "return true;\n                },\n            };\n            sources.push"),
         }),
         "source_check_equivalence": ("proof", {}),
         "consistent_aliases_have_one_version": ("proof", {})},
        ("one fixed catalog supplies each declared parent and SQL answers each resolved address from one snapshot",
         "each optional expectation is the result of looking up that source's exact type and ID in the staged map for the commit world"),
        ("prove catalog extraction, complete staging, canonical duplicate rejection and the SQL snapshot implementation",
         "check staged keys outside the supplied sources and prove historical-root checks for reintroduced types and model-to-catalog extraction across definition changes",
         "bind the policy revision and all submitted effects to authorization",
         "prove publication, crash recovery and response correspondence")),
    "grid": Bridge(
        BRIDGE, "durable->authority", (STORE, SUBJECTS, FLOW, CALLER, VISIBILITY, BRIDGE),
        "same-caller population and value requests with scoped authority, exact reveal grants and typed label-flow occurrence disclosure, inherited review holds and versioned snapshots to typed disclosure for arbitrary slot, required-label and review subject sequences",
        {"request_binding_matches": ("exec", REQUEST_FAULTS),
         "label_flows": ("exec", LABEL_FLOW_FAULTS),
         "all_labels_flow": ("exec", LABEL_SEQ_FAULTS),
         "occurrence_permitted": ("exec", OCCURRENCE_FAULTS),
         "consume_slots": ("exec", {"ignore-unfilled-slots": ("snapshot.is_complete()", "true")}),
         "read_all": ("exec", {
            "reuse-another-revision": ("binding.fact, binding.marked, count", "binding.fact, binding.requested, count"),
            "echo-request-as-fact": ("binding.requested, binding.fact, binding.marked, count", "binding.requested, binding.requested, binding.marked, count"),
            "echo-request-as-live-row": ("binding.live, binding.scope, binding.stored_scope", "binding.requested, binding.scope, binding.scope"),
        }),
         "exact_grid_observations": ("exec", HANDOFF_FAULTS)},
        ("the slots and count describe this object and revision",
         "the supplied permissions, review subjects and type hierarchy are current",
         "the supplied exact reveal grants, clearance and required label sequences match the active catalog, identity properties, normalization and read role for this row"),
        ("read the right object and scope from storage", "preserve classifications through recovery and migration",
         "derive permission, active review subjects and the model hierarchy for this revision",
         "extract required occurrence, identity and action-call labels, issue caller clearance and verify catalog, role and compartment normalization",
         "bind the production caller to this composition")),
    "fields": Bridge(
        FIELDS_BRIDGE, "durable->authority", (STORE, SUBJECTS, FLOW, CALLER, VISIBILITY, BRIDGE, PROJECTION, FIELDS_BRIDGE),
        "current row evidence to typed field decisions, including insertion of hidden rows and changes to concealed values across arbitrary histories",
        {"exact_grid_field_release": ("exec", {
            "assume-row-values": (", row_population, row_values, source_population, source_values, fields, (),",
                                  ", row_population, true, source_population, source_values, fields, (),"),
            "assume-source-population": (", row_values, source_population, source_values, fields, (),",
                                         ", row_values, true, source_values, fields, (),"),
            "count-omitted-row": ("None => None,", "None => Some(RowFieldsRelease::Quarantined),"),
            "drop-approved-quarantine": ("Some(Disclosure::Quarantined) => Some(RowFieldsRelease::Quarantined),",
                                         "Some(Disclosure::Quarantined) => None,"),
            "project-withheld": ("Some(RowFieldsRelease::Withheld(identity)),",
                                 "Some(RowFieldsRelease::Projected(identity, Vec::new())),"),
            "fake-pseudonym-key": ("project_fields(raw_fields, has_pseudonym_key)", "project_fields(raw_fields, true)"),
            "discard-all-fields": ("project_fields(raw_fields, has_pseudonym_key)", "project_fields(Vec::new(), has_pseudonym_key)"),
            "withhold-all-projections": ("Some(RowFieldsRelease::Projected(identity, projected))",
                                         "Some(RowFieldsRelease::Withheld(identity))"),
        }),
         "exact_grid_fields_release_reversed": ("exec", {
            "drop-reversed-grid-field-rows": ("\n        result", "\n        Vec::new()"),
         }),
         "exact_grid_fields_release": ("exec", {
            "drop-grid-field-batch": ("exact_grid_fields_release_reversed(reversed, has_pseudonym_key)", "Vec::new()"),
            "fake-batch-pseudonym-key": ("exact_grid_fields_release_reversed(reversed, has_pseudonym_key)",
                                          "exact_grid_fields_release_reversed(reversed, true)"),
         }),
         "permission_collapse_noninterference": ("proof", {}),
         "hidden_row_is_inert_at_every_position": ("proof", {}),
         "concealed_changes_preserve_grid_release": ("proof", {})},
        ("the pending fields and mask policies describe the same classified row, caller and revision supplied to grid disclosure",),
        ("discharge the grid classification, authority and clearance assumptions",
         "derive property markings, null tests, policy resolution, reveal grants and key availability from the pinned input",
         "bind iteration, mask rendering, result assembly and serialization to the typed decisions")),
    "search": Bridge(
        SEARCH_BRIDGE, "authority->derived", (STORE, SUBJECTS, FLOW, CALLER, VISIBILITY, BRIDGE, SEARCH, SEARCH_BRIDGE),
        "grid disclosure and authorized search eligibility for arbitrary row sequences with exact object, revision, segment and document matching",
        {"include_row": ("exec", SEARCH_FAULTS),
         "excluded_row_is_inert_at_every_position": ("proof", {}),
         "selected_identities": ("exec", {"drop-visible-search-rows": ("\n        identities", "\n        Vec::new()")})},
        ("the supplied row and field evidence is current", "the predicate and restricted-field flags match the query"),
        ("build evidence from the indexed and current fields", "bind the actual corpus to the selected rows",
         "preserve authorization through ranking, pagination and aggregation", "account for counts, errors and timing")),
    "evolution_source": Bridge(
        EVOLUTION_TO_SOURCE, "evolution->source",
        (LIMITS_CORE, ARTIFACT_GOVERNANCE, INTEGRITY, EVOLUTION_TO_SOURCE),
        "engine release compatibility, schema and pack-lock/dependency receipt agreement, upgrade invalidation, trusted source integrity flow and direct-write artifact governance",
        {"admit_source_parts": ("exec", {
            "skip-source-evidence-check": ("Err(_) => return None,", "Err(_) => ReleaseAdmission::Current,"),
            "skip-dependency-integrity-join": ("integrity_join(dependency_integrity, bundle_integrity)", "bundle_integrity"),
            "skip-bundle-integrity-join": ("integrity_join(dependency_integrity, bundle_integrity)", "dependency_integrity"),
            "skip-integrity-flow-check": ("if !integrity_flows_to(joined, IntegrityLevel::Trusted) {", "if false {"),
            "bypass-direct-write-governance": ("if !direct_artifact_write_allowed(kind, lifecycle) {", "if false {"),
            "reject-all-source-bundles": ("\n        Some(admission)", "\n        None"),
        }),
         "admit_source_bundle": ("exec", {
            "forge-trusted-dependency-in-handoff": ("req.dependency_integrity,", "IntegrityLevel::Trusted,"),
         }),
         "revalidate_source_bundle_after_upgrade": ("exec", {
            "reuse-prior-admission-across-upgrade": ("let _ = prior_admission;", "return Some(prior_admission);"),
            "skip-prior-validation-on-upgrade": ("None => return None,", "None => ReleaseAdmission::Current,"),
         }),
         "independent_specs_agree": ("proof", {}),
         "upgrade_invalidates_incompatible_source_handoff": ("proof", {}),
         "authority_bearing_direct_write_never_admitted": ("proof", {}),
         "untrusted_source_or_dependency_never_admitted": ("proof", {}),
         "witness_direct_source_schema_v14": ("proof", {}),
         "witness_governed_active_entity_v14": ("proof", {}),
         "witness_compatible_upgrade_and_invalidation": ("proof", {})},
        ("supplied digests are collision-free SHA-256 hashes of canonical active artifacts, pack lock entries and limit profiles",
         "caller supplies the running engine window and active schema version from the live host configuration"),
        ("prove canonical SHA-256 digest computation and JSON parsing for receipts and pack locks",
         "wire host startup source-receipt loading to check_source_evidence_compatibility across every entry point")),
    "evolution_execution": Bridge(
        EVOLUTION_TO_EXECUTION, "evolution->execution",
        (LIMITS_CORE, SCALED_QUOTIENT, EVOLUTION_TO_EXECUTION),
        "running engine release compatibility, non-loosening of admitted execution limits, exact scaled-quotient arithmetic under metered fuel, slice and envelope exhaustion refusal and sticky exhaustion across arbitrary execution traces",
        {"open_execution_turn": ("exec", {
            "admit-loosened-or-incompatible-turn": ("Err(_) => return None,", "Err(_) => ReleaseAdmission::Current,"),
            "init-slice-from-admitted-bounds": (
                "SliceMeterCore::new(\n            runtime.max_slice_records,\n            runtime.max_slice_bytes,\n            runtime.max_slice_depth,\n        )",
                "SliceMeterCore::new(\n            admitted.max_slice_records,\n            admitted.max_slice_bytes,\n            admitted.max_slice_depth,\n        )",
            ),
            "open-pre-exhausted-turn": ("exhausted: false,", "exhausted: true,"),
        }),
         "execute_turn_step": ("exec", {
            "ignore-prior-exhaustion": ("if turn.exhausted || turn.completed {\n            return StepOutcome::Refused;\n        }",
                                        "if false {\n            return StepOutcome::Refused;\n        }"),
            "clear-exhaustion-on-slice-refusal": (
                "Err(_) => {\n                    turn.exhausted = true;\n                    StepOutcome::Refused\n                }",
                "Err(_) => {\n                    StepOutcome::Refused\n                }",
            ),
            "allow-zero-cost-quotient": (
                "if fuel_cost == 0_u64 {\n                    turn.exhausted = true;\n                    return StepOutcome::Refused;\n                }",
                "if false {\n                    turn.exhausted = true;\n                    return StepOutcome::Refused;\n                }",
            ),
            "charge-fuel-against-admitted-not-runtime": (
                "Some(spent) if spent <= turn.runtime_bounds.fuel_limit => spent,",
                "Some(spent) if spent <= turn.admitted_bounds.fuel_limit => spent,",
            ),
            "skip-fuel-charge-on-quotient": (
                "turn.fuel_spent = next_fuel;",
                "let _ = next_fuel;",
            ),
            "ignore-quotient-trap": (
                "Err(QuotientRefusal::ZeroDivisor)\n"
                "                    | Err(QuotientRefusal::Overflow)\n"
                "                    | Err(QuotientRefusal::Inexact) => {\n"
                "                        turn.exhausted = true;\n"
                "                        StepOutcome::Refused\n"
                "                    }",
                "Err(QuotientRefusal::ZeroDivisor)\n"
                "                    | Err(QuotientRefusal::Overflow)\n"
                "                    | Err(QuotientRefusal::Inexact) => {\n"
                "                        StepOutcome::Quotient(0_i128)\n"
                "                    }",
            ),
            "bypass-envelope-byte-bound": (
                "check_envelope_bound(turn.runtime_bounds.max_output_bytes, serialized_bytes)",
                "check_envelope_bound(turn.admitted_bounds.max_output_bytes, serialized_bytes)",
            ),
            "bypass-envelope-count-bound": (
                "max_events: turn.runtime_bounds.max_events,",
                "max_events: turn.admitted_bounds.max_events,",
            ),
            "allow-second-envelope-in-turn": (
                "turn.completed = true;\n                StepOutcome::EnvelopeEmitted",
                "StepOutcome::EnvelopeEmitted",
            ),
         }),
         "run_execution_trace": ("exec", {
            "skip-trace-step-execution": ("\n        (current, admitted_steps)", "\n        (current, steps.len())"),
            "noop-trace-returns-zero": (
                "if steps.len() == 0_usize {\n            return (initial, 0_usize);\n        }",
                "if true {\n            return (initial, 0_usize);\n        }",
            ),
         }),
         "tighter_runtime_refines_admitted_caps": ("proof", {}),
         "exhaustion_is_sticky_across_all_steps": ("proof", {}),
         "incompatible_release_never_opens_turn": ("proof", {}),
         "witness_nominal_v14_turn": ("proof", {}),
         "witness_tightened_caps_and_exhaustion_refusal": ("proof", {}),
         "witness_compatible_upgrade_and_overflow_refusal": ("proof", {})},
        ("host maps ResourceLimitProfile fields faithfully into ExecutionBounds and supplies the running binary's true EngineWindow",
         "runtime TurnFuel shares the same monotonic non-reusable exhaustion semantics as the metered fuel counter"),
        ("compose directly with fuel_core.rs once FuelState::wf and FuelState::admits are pub(crate) open",
         "prove physical memory/CPU qualification ceilings and host serialization byte counting")),
}


CATALOGUE_DECISION = "covers_bits(required, grants, &closure)"
LOCAL_COMPOSITIONS = {
    "checked_batch": Bridge(
        MODEL, "durable", (DECISION, MODEL),
        "Sequential atomic publication, replay precedence and fresh-key version safety with three witnesses.",
        {symbol: ("proof", {name: (before, after) for name, (target, before, after) in FORMAL.items()
                            if target == symbol}) for symbol in NAMES},
        ("canonical key and digest input, distinct writes and bounded labels",),
        ("relate staged records to SQL, concurrent histories, durable recovery and full label semantics",)),
    "catalogue": Bridge(
        CATALOGUE, "authority", (FLOW, BITS, CATALOGUE),
        "the compiled mask decision agrees with dotted path coverage for all masks, including unknown bits",
        {"catalogue_covers_bits": ("exec", {
            "invert-grant-direction": (CATALOGUE_DECISION, "covers_bits(grants, required, &closure)"),
            "bypass-hierarchy": (CATALOGUE_DECISION, "required & !grants == 0"),
            "implicit-grant": (CATALOGUE_DECISION, "covers_bits(required, grants | required, &closure)"),
            "reject-all-catalogue": (CATALOGUE_DECISION, "false"),
            "accept-all-catalogue": (CATALOGUE_DECISION, "true"),
        }),
         "closure_covers_bits_iff_catalogue_paths": ("proof", {}),
         "unknown_required_bit_is_never_covered": ("proof", {}),
         "unknown_grant_bits_are_inert": ("proof", {}),
         "catalogue_coverage_is_transitive": ("proof", {})},
        (),
        ("bind the path sequence and both masks to the live catalog",)),
    "overflow": Bridge(
        OVERFLOW, "authority", (FLOW, BITS, CATALOGUE, OVERFLOW),
        "mask coverage followed by unbounded overflow coverage agrees with coverage of every encoded path",
        {"overflow_parent_cannot_cover_bit_child": ("proof", {}),
         "compiled_closure_and_overflow_iff_all_encoded_paths_covered": ("proof", {}),
         "split_catalogue_flows_reflexive": ("proof", {}),
         "split_catalogue_flows_transitive": ("proof", {})},
        ("the catalogue is strictly ordered by UTF-8 bytes and labels encode its trusted entries",
         "the closure was computed for the leading bit paths of that catalogue"),
        ("prove ordered catalogue extraction, label construction and normalization",
         "bind the overflow traversal, integrity, local-only and severity checks")),
    "booking": Bridge(
        BOOKING, "commit", (RESOLUTION, BOOKING),
        "production reservation decisions, deadline admission, and signed-leg remainder validation/subtraction (per-leg lemmas over signed i128 legs); for a single non-negative scalar hold satisfying booking_conserved, these compose into conserved holds, capacity preservation, open partial resolutions, at-most-one terminal close and deadline expiry across arbitrary traces and weakly fair schedules",
        {"booking_open": ("exec", {
            "open-expired-booking": ("if !reserve_deadline_valid(now, deadline)", "if false"),
            "open-over-capacity-booking": ("if total <= 0_i128 || !leg_remaining_valid(total, capacity)", "if total <= 0_i128"),
            "open-booking-with-zero-hold": ("held: total,", "held: 0_i128,"),
            "open-booking-already-posted": ("status: ReservationStatus::Open,", "status: ReservationStatus::Posted,"),
        }),
         "booking_step": ("exec", {
            "regress-booking-clock": ("if state.now < event.clock { event.clock } else { state.now }", "event.clock"),
            "drop-post-accounting": ("match state.posted.checked_add(amount)", "match Some(state.posted)"),
            "drop-void-accounting": ("match state.released.checked_add(amount)", "match Some(state.released)"),
            "drop-expire-release": ("match state.released.checked_add(state.held)", "match Some(state.released)"),
            "bypass-post-identity-check": (
                "decide(state.status, Action::Post, now, state.deadline, posting_id_valid)",
                "decide(state.status, Action::Post, now, state.deadline, true)",
            ),
            "close-partial-post-early": (
                "state, now, posted, rem, state.released, finish(target, rem == 0_i128),",
                "state, now, posted, rem, state.released, finish(target, true),",
            ),
            "keep-held-after-expiry": ("subtract_remaining(state.held, state.held)", "Some(state.held)"),
        }),
         "booking_run_trace": ("exec", {
            "skip-booking-history": ("\n        current", "\n        initial"),
        }),
         "booking_history_conserves_initial_hold": ("proof", {}),
         "booking_partial_resolutions_stay_open": ("proof", {}),
         "booking_deadline_expiry_terminates_trace": ("proof", {}),
         "booking_fair_expiry_terminates_schedule": ("proof", {})},
        ("logical clocks supplied by the host are nondecreasing across committed steps",
         "trace, partial-resolution and expiry theorems assume a single non-negative scalar hold satisfying booking_conserved (non-negative posted, held, released and total summing within bounded i128)",
         "for liveness, the host clock eventually reaches the deadline and expiry scheduling is weakly fair"),
        ("discharge booking_conserved from persisted reservation rows and prove multi-leg signed funding, gross/net balance updates and string parsing in prepare_quantity",
         "prove concurrent balance fencing, SQLite persistence, crash recovery and idempotent replay",
         "bind the production expiry scheduler and host clock delivery to the weak-fairness premise")),
    "noninterference": Bridge(
        NONINTERFERENCE, "derived", (REVISION, SEARCH, NONINTERFERENCE),
        "for one caller, search over any two corpora that agree on the current disclosed projection returns the same hits, order, scores and total, equals exhaustive ranking of that projection under early termination, and never returns a document whose query terms are all withheld",
        {"noninterference": ("proof", {}),
         "row_equivalent": ("proof", {
             "search-model-filter-hidden-field": ModelFault(
                 "engine_row", "filter_shown(caller, query, key)", "true"),
             "search-model-skip-filter": ModelFault(
                 "engine_row", "selected(query, doc.fields)", "true"),
         }),
         "early_stop_is_exact": ("proof", {}),
         "withheld_match_is_absent": ("proof", {}),
         "hidden_change_witness": ("proof", {}),
         "tied_bound_witness": ("proof", {}),
         "withheld_term_witness": ("proof", {})},
        ("every block bound is at least the score of each matching document it covers",
         "one place in the index holds one document and the key sequence covers every indexed key",
         "scores are exact integers and depend only on the disclosed corpus and the row"),
        ("prove bound dominance for floating-point term scores and block summaries",
         "relate the shipped maps, postings, sort and block loading to the modelled corpus, order and scan",
         "extend the model to vector scores, rank fusion, snippets, errors, fetch counts and timing",
         "derive disclosure and binding from the caller's grants at the queried revision")),
}
COMPOSITIONS = BRIDGES | LOCAL_COMPOSITIONS


def bridge_function(source, symbol):
    declaration, = re.finditer(rf"\bfn {re.escape(symbol)}(?:<[^>\n]+>)?\(", source)
    start = source.index("\n    {", declaration.end())
    end = source.index("\n    }", start)
    return declaration.start(), start, end


def bridge_material(key):
    bridge = COMPOSITIONS[key]
    source = (ROOT / bridge.path).read_text()
    inputs = {file: sha((ROOT / file).read_bytes()) for file in bridge.files}
    queries, mutants, rejected = {}, {}, {}
    for symbol, (mode, faults) in bridge.queries.items():
        declaration, start, end = bridge_function(source, symbol)
        statement = source[declaration:start]
        if "ensures" not in statement or (mode == "exec" and not faults):
            raise ValueError(f"{key}: no contract or mutations for {symbol}")
        queries[symbol] = {"mode": mode, "statement_sha256": sha(statement.encode())}
        if key == "checked_batch":
            _, start, end = bridge_function(source, "transaction")
        for name, edit in faults.items():
            if isinstance(edit, ModelFault):
                _, left, right = bridge_function(source, edit.target)
                old, new = edit.before, edit.after
            else:
                left, right = start, end
                old, new = edit
            implementation = source[left:right]
            if implementation.count(old) != 1 or old == new or name in mutants:
                raise ValueError(f"{name}: missing, inert or ambiguous handoff control")
            changed = source[:left] + implementation.replace(old, new) + source[right:]
            mutants[name] = changed
            rejected[name] = {"function": symbol, "mutant_sha256": sha(changed.encode())}
    return {
        "link": bridge.link, "scope": bridge.scope, "inputs_sha256": inputs,
        "queries": queries, "rejected_mutants": rejected,
        "assumptions": list(bridge.assumptions), "open_steps": list(bridge.open_steps),
        "implementation_correspondence": "structural",
    }, mutants


def check_bridge_queries(file, response, expected):
    result = response["verification-results"]
    if (result["success"] is not True or result["is-verifying-entire-crate"] is not True
            or result["encountered-error"] is not False or result["encountered-vir-error"] is not False
            or result["errors"] != 0 or type(result["verified"]) is not int
            or result["verified"] < len(expected) or not expected):
        raise ValueError(f"{file.name}: incomplete handoff proof")
    modes = {}
    for module in response["times-ms"]["smt"]["smt-run-module-times"]:
        for query in module["function-breakdown"]:
            name = query["function"].removeprefix(file.stem + "::")
            if query["success"] is not True or name in modes:
                raise ValueError(f"{file.name}: failed or ambiguous verification for {name}")
            if name in expected:
                modes[name] = query.get("mode:")
    if modes != {name: item["mode"] for name, item in expected.items()}:
        raise ValueError(f"{file.name}: incorrect or missing handoff queries {modes}")


def check_bridge(work, key):
    material, mutants = bridge_material(key)
    for path, digest in material["inputs_sha256"].items():
        target = work / path
        target.parent.mkdir(parents=True, exist_ok=True)
        data = (ROOT / path).read_bytes()
        if sha(data) != digest:
            raise ValueError(f"changed handoff input {path}")
        target.write_bytes(data)
    file = work / COMPOSITIONS[key].path
    clean = subprocess.run(["verus", "--time", "--output-json", *FLAGS, str(file)], cwd=work, text=True,
                           capture_output=True, timeout=120)
    if clean.returncode:
        raise ValueError(f"{key}: clean handoff did not prove\n{clean.stderr}")
    check_bridge_queries(file, json.loads(clean.stdout), material["queries"])
    for name, changed in mutants.items():
        file.write_text(changed)
        symbol = material["rejected_mutants"][name]["function"]
        start, end, _ = bridge_function(changed, symbol)
        lines = range(changed.count("\n", 0, start) + 1, changed.count("\n", 0, end) + 2)
        if key == "checked_batch":
            status, summaries, output = verify(file, work)
            diagnostics = re.findall(r"(?ms)^error: (.*?)(?=^error|^warning|^note|\Z)", output)
            located = any(error.startswith(("postcondition not satisfied", "assertion failed"))
                          and any(int(line) in lines for line in re.findall(r"checked_batch.rs:(\d+):", error))
                          for error in diagnostics)
            if status != 1 or len(summaries) != 1 or not int(summaries[0][1]) or not located:
                raise ValueError(f"{name} must fail in {symbol}\n{output}")
            print(f"rejected {name} in {symbol}", file=sys.stderr)
        else:
            require_rejection(work, name, file, lines)
    return material


def check_module(work, unit, cases):
    work.mkdir(parents=True)
    original = ROOT / unit
    data = original.read_bytes()
    status, summaries, output = verify(original, work)
    if status or len(summaries) != 1 or int(summaries[0][0]) == 0 or int(summaries[0][1]):
        raise ValueError(f"{unit}: clean program did not prove\n{output}")
    controls = {}
    file = work / original.name
    for name, law, function, before, after in cases:
        changed, lines = mutate(data.decode(), function, before, after)
        file.write_text(changed)
        require_rejection(work, name, file, lines)
        controls[name] = {"law": law, "module": unit, "function": function,
                          "mutant_sha256": sha(file.read_bytes()), "failure": "postcondition"}
    return sha(data), controls


class ControlFailures(RuntimeError):
    def __init__(self, failures):
        self.failures = failures
        details = "\n".join(
            f"{name}\n{detail.rstrip()}" for name, detail in failures
        )
        super().__init__(f"{len(failures)} independent engine proof control job(s) failed\n{details}")


def run_formal(work):
    policy = json.loads(POLICY.read_bytes())
    if {law for _, law, *_ in CONTROLS} != set(policy["laws"]):
        raise ValueError("each required law needs a negative control")
    modules = json.loads((ROOT / "crates/norn-skeleton-guard/verus-manifest.json").read_bytes())["modules"]
    grouped, names = {}, set()
    for name, law, unit, function, before, after in CONTROLS:
        if unit not in modules or name in names:
            raise ValueError(f"{name}: unregistered module or duplicate control")
        names.add(name)
        grouped.setdefault(unit, []).append((name, law, function, before, after))
    audited, controls, handoffs, local = {}, {}, {}, {}
    if set(BRIDGES) & set(LOCAL_COMPOSITIONS):
        raise ValueError("ambiguous composition identity")
    failures = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        links = {key: pool.submit(check_bridge, work / key, key) for key in COMPOSITIONS}
        jobs = {unit: pool.submit(check_module, work / str(i), unit, cases)
                for i, (unit, cases) in enumerate(grouped.items())}
        for unit, job in jobs.items():
            try:
                audited[unit], results = job.result()
                controls.update(results)
            except Exception:
                failures.append((f"Verus module {unit}", traceback.format_exc()))
        for key, job in links.items():
            try:
                group = handoffs if key in BRIDGES else local
                group[key] = job.result()
            except Exception:
                failures.append((f"Verus composition {key}", traceback.format_exc()))
    if failures:
        raise ControlFailures(failures)
    return {"scope": "sampled implementation mutations", "policy_sha256": sha(POLICY.read_bytes()),
            "modules": audited, "controls": controls, "handoffs": handoffs, "local_compositions": local}


def run_engine_runtime(work):
    try:
        runtime = check_runtime(work / "runtime")
    except Exception:
        raise ControlFailures([("runtime mutations", traceback.format_exc())])
    return {"scope": "sampled runtime mutations", "policy_sha256": sha(POLICY.read_bytes()),
            "runtime": runtime}


def run_match_runtime(work):
    try:
        match_results = check_match(work / "match")
    except Exception:
        raise ControlFailures([("match runtime", traceback.format_exc())])
    return {"scope": "sampled match runtime mutations", "policy_sha256": sha(POLICY.read_bytes()),
            "match_runtime": match_results}


def run_batch_runtime(work):
    try:
        batch_results = check_batch_runtime(work / "batch")
    except Exception:
        raise ControlFailures([("checked batch runtime", traceback.format_exc())])
    return {"scope": "sampled checked batch runtime mutations", "policy_sha256": sha(POLICY.read_bytes()),
            "batch_runtime": batch_results}


def run_evolution_engine_runtime(work):
    try:
        evolution_results = check_evolution_engine_runtime(work / "evolution-engine")
    except Exception:
        raise ControlFailures([("evolution engine runtime", traceback.format_exc())])
    return {"scope": "sampled evolution engine runtime mutations", "policy_sha256": sha(POLICY.read_bytes()),
            "evolution_engine_runtime": evolution_results}


def run_evolution_cli_runtime(work):
    try:
        evolution_results = check_evolution_cli_runtime(work / "evolution-cli")
    except Exception:
        raise ControlFailures([("evolution cli runtime", traceback.format_exc())])
    return {"scope": "sampled evolution cli runtime mutations", "policy_sha256": sha(POLICY.read_bytes()),
            "evolution_cli_runtime": evolution_results}


def run(work, mode):
    if mode == "formal":
        return run_formal(work)
    if mode == "engine-runtime":
        return run_engine_runtime(work)
    if mode == "match-runtime":
        return run_match_runtime(work)
    if mode == "batch-runtime":
        return run_batch_runtime(work)
    if mode == "evolution-engine-runtime":
        return run_evolution_engine_runtime(work)
    if mode == "evolution-cli-runtime":
        return run_evolution_cli_runtime(work)
    raise ValueError(f"unsupported controls mode: {mode}")


def parse_mode(argv):
    if argv == ["--formal"]:
        return "formal"
    if argv == ["--engine-runtime"]:
        return "engine-runtime"
    if argv == ["--match-runtime"]:
        return "match-runtime"
    if argv == ["--batch-runtime"]:
        return "batch-runtime"
    if argv == ["--evolution-engine-runtime"]:
        return "evolution-engine-runtime"
    if argv == ["--evolution-cli-runtime"]:
        return "evolution-cli-runtime"
    raise ValueError(
        "usage: controls.py <--formal|--engine-runtime|--match-runtime|--batch-runtime|"
        "--evolution-engine-runtime|--evolution-cli-runtime>"
    )


def main(argv=None):
    try:
        mode = parse_mode(sys.argv[1:] if argv is None else argv)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    try:
        with tempfile.TemporaryDirectory() as tmp:
            report = run(Path(tmp), mode=mode)
    except ControlFailures as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
