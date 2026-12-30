from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from correspondence import (
    ROOT,
    load_repo_sources,
    parse_rust_verus_core,
    parse_spock_spec,
    run_spock_bfs,
    verify_correspondence,
    verify_correspondence_sources,
)


COMPOSED_SPOCK = "formal/spock/cell_commit_reactivity_composed.spock"
CELL_WRITE_SPOCK = "formal/spock/cell_write.spock"
HOSTED_TIMERS_SPOCK = "formal/spock/hosted_timers.spock"
REACTIVITY_SPOCK = "formal/spock/commit_reactivity.spock"
PIPELINE_RS = "crates/norn-kernel/src/pipeline_compose_core.rs"
REPLAY_RS = "crates/norn-kernel/src/action_commit/v2_replay_core.rs"
TIMER_RS = "crates/norn-cell/src/timer_hold_core.rs"
SIGHT_RS = "crates/norn-cell/src/sight_core.rs"


class CorrespondenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rust_sources, cls.spock_sources = load_repo_sources(ROOT)

    def _sources(self) -> tuple[dict[str, str], dict[str, str]]:
        return dict(self.rust_sources), dict(self.spock_sources)

    def test_repo_verus_spock_correspondence_passes(self) -> None:
        report = verify_correspondence(ROOT)
        self.assertTrue(report.ok, f"unexpected correspondence failures: {report.errors}")
        self.assertEqual(len(report.checked_pairs), 4)
        for model in ("composed_safe", "conditional_write", "hosted_timers", "live"):
            self.assertIn(model, report.bfs_summaries)
        self.assertFalse(report.bfs_summaries["composed_safe"].truncated)
        self.assertFalse(report.bfs_summaries["conditional_write"].truncated)
        self.assertFalse(report.bfs_summaries["hosted_timers"].truncated)
        self.assertTrue(report.bfs_summaries["live"].truncated)

    def test_pipeline_compose_core_composes_all_seven_real_sibling_cores_without_dup_mod(
        self,
    ) -> None:
        parsed = parse_rust_verus_core(self.rust_sources[PIPELINE_RS], PIPELINE_RS)
        self.assertEqual(
            parsed.sibling_cores,
            {
                "limits_core",
                "v2_replay_core",
                "read_token_check",
                "ifc_core",
                "v2_claims_core",
                "commit_versions",
                "timer_schedule",
            },
        )
        self.assertEqual(parsed.unconditional_path_mods, frozenset())
        self.assertNotIn("call", parsed.structs["ComposedCommitInput"])
        for fn_name, fn in parsed.exec_functions.items():
            if fn.is_pub and fn_name != "decide_composed_commit":
                self.assertNotIn("ComposedCommitReceipt", fn.return_type)

    def test_parsed_spock_ast_bfs_safe_and_6x6_single_fault_matrix(self) -> None:
        spec = parse_spock_spec(self.spock_sources[COMPOSED_SPOCK], COMPOSED_SPOCK)
        safe = run_spock_bfs(spec, "composed_safe", witness_model="composed_paths")
        self.assertFalse(safe.truncated)
        self.assertGreaterEqual(safe.states, 100)
        self.assertLessEqual(safe.states, 5000)
        self.assertTrue(all(v == 0 for v in safe.violations.values()), safe.violations)
        self.assertEqual(len(safe.witnesses), 10)
        self.assertTrue(all(safe.witnesses.values()), safe.witnesses)

        expected_mutants = (
            ("phantom_notify_fault", "no_phantom_notification"),
            ("stale_outbox_fault", "no_stale_outbox_after_failover"),
            ("stale_leader_commit_fault", "no_stale_leader_commit"),
            ("split_brain_payload_fault", "outbox_and_live_revision_agree"),
            ("overwrite_pending_outbox_fault", "no_lost_outbox_entry"),
            ("subscriber_gap_fault", "resumed_subscriber_catches_up_without_gap"),
        )
        for model_name, target in expected_mutants:
            res = run_spock_bfs(spec, model_name)
            self.assertFalse(res.truncated)
            self.assertGreater(res.violations[target], 0, f"{model_name} missed {target}")
            others = {k: v for k, v in res.violations.items() if k != target}
            self.assertTrue(all(v == 0 for v in others.values()), f"{model_name}: {others}")

    def test_spock_ast_mutation_trivial_invariants_overwrite_and_idle_drop_caught(self) -> None:
        for inv_old, inv_new, needle in (
            (
                "    fn no_phantom_notification(self) -> Bool {\n"
                "        self.sub_rev <= self.durable_rev\n"
                "            && (self.sub_rev == 0 || self.sub_val == committed_val(self, self.sub_rev))\n"
                "    }",
                "    fn no_phantom_notification(self) -> Bool {\n        true\n    }",
                "no_phantom_notification",
            ),
            (
                "    fn no_stale_outbox_after_failover(self, next: State) -> Bool {\n"
                "        (next.outcome == OutboxDispatched) ==> (next.last_outbox_gen == self.lease_gen)\n"
                "    }",
                "    fn no_stale_outbox_after_failover(self, next: State) -> Bool {\n        true\n    }",
                "no_stale_outbox_after_failover",
            ),
            (
                "    const OVERWRITE_PENDING_OUTBOX = false;",
                "    const OVERWRITE_PENDING_OUTBOX = true;",
                "no_lost_outbox_entry",
            ),
            (
                "                outbox_state: Queued,",
                "                outbox_state: if new_rev == 2 && v == 1 { Idle } else { Queued },",
                "no_lost_outbox_entry",
            ),
        ):
            rust_s, spock_s = self._sources()
            mutated = spock_s[COMPOSED_SPOCK].replace(inv_old, inv_new, 1)
            self.assertNotEqual(mutated, spock_s[COMPOSED_SPOCK])
            spock_s[COMPOSED_SPOCK] = mutated
            report = verify_correspondence_sources(rust_s, spock_s)
            self.assertFalse(report.ok)
            self.assertTrue(any(needle in e for e in report.errors), report.errors)

    def test_spock_ast_mutation_inverted_fence_and_dropped_guards_caught(self) -> None:
        cases = (
            (
                "if self.outbox_gen < self.lease_gen && !SKIP_OUTBOX_FENCE {",
                "if self.outbox_gen < self.lease_gen && SKIP_OUTBOX_FENCE {",
                "no_stale_outbox_after_failover",
            ),
            (
                "if self.outbox_gen < self.lease_gen && !SKIP_OUTBOX_FENCE {",
                "if false && !SKIP_OUTBOX_FENCE {",
                "no_stale_outbox_after_failover",
            ),
            (
                "require self.sub_connected && self.sub_rev < self.durable_rev;",
                "require self.sub_connected && self.sub_rev <= 2;",
                "no_phantom_notification",
            ),
            (
                "let next_rev = self.sub_rev + 1;",
                "let next_rev = self.durable_rev;",
                "resumed_subscriber_catches_up_without_gap",
            ),
        )
        for old, new, needle in cases:
            rust_s, spock_s = self._sources()
            mutated = spock_s[COMPOSED_SPOCK].replace(old, new)
            self.assertNotEqual(mutated, spock_s[COMPOSED_SPOCK])
            spock_s[COMPOSED_SPOCK] = mutated
            report = verify_correspondence_sources(rust_s, spock_s)
            self.assertFalse(report.ok)
            self.assertTrue(any(needle in e for e in report.errors), report.errors)

    def test_spock_ast_mutation_removing_actions_or_refusals_from_next_caught(self) -> None:
        for line in (
            "            self.durable_commit(),\n",
            "            self.failover(),\n",
            "            self.notify_live(),\n",
            "            any expected: Rev { self.refuse_stale_version(expected) },\n",
            "            any key_rev: Val { self.refuse_replay_duplicate(key_rev) },\n",
            "            any required_level: Val { any actor_level: 0..=1 { self.refuse_ifc_clearance(required_level, actor_level) } },\n",
            "            self.refuse_claim_conflict(),\n",
            "            any storage_ver: 0..=1 { self.refuse_storage_bound(storage_ver) },\n",
        ):
            rust_s, spock_s = self._sources()
            mutated = spock_s[COMPOSED_SPOCK].replace(line, "")
            self.assertNotEqual(mutated, spock_s[COMPOSED_SPOCK])
            spock_s[COMPOSED_SPOCK] = mutated
            report = verify_correspondence_sources(rust_s, spock_s)
            self.assertFalse(report.ok, f"removing {line.strip()} was not caught")

    def test_mutation_unreachable_and_weakened_refusal_guards_caught(self) -> None:
        cases = (
            ("&& storage_ver == 0;", "&& storage_ver == 2;", "refuse_storage_bound"),
            ("&& expected != self.durable_rev;", "&& expected == self.durable_rev;", "refuse_stale_version"),
            ("&& expected != self.durable_rev;", "&& expected > self.durable_rev;", "refuse_stale_version"),
            ("&& key_rev <= self.durable_rev;", "&& key_rev > self.durable_rev;", "refuse_replay_duplicate"),
            ("&& key_rev <= self.durable_rev;", "&& key_rev < self.durable_rev;", "refuse_replay_duplicate"),
            ("&& key_rev <= self.durable_rev;", "&& key_rev == self.durable_rev;", "refuse_replay_duplicate"),
            ("&& required_level > actor_level;", "&& required_level <= actor_level;", "refuse_ifc_clearance"),
            ("&& required_level > actor_level;", "&& required_level == 2;", "refuse_ifc_clearance"),
            ("&& self.durable_rev >= 1;", "&& self.durable_rev >= 2;", "refuse_claim_conflict"),
            ("&& self.durable_rev >= 1;", "&& self.durable_rev == 1;", "refuse_claim_conflict"),
        )
        for old, new, needle in cases:
            rust_s, spock_s = self._sources()
            mutated = spock_s[COMPOSED_SPOCK].replace(old, new)
            self.assertNotEqual(mutated, spock_s[COMPOSED_SPOCK])
            spock_s[COMPOSED_SPOCK] = mutated
            report = verify_correspondence_sources(rust_s, spock_s)
            self.assertFalse(report.ok, f"mutation {old!r} -> {new!r} survived")
            self.assertTrue(any(needle in e for e in report.errors), report.errors)

    def test_mutation_cell_write_reversed_or_weakened_reject_operator_caught(self) -> None:
        for replacement in (
            "require expected == self.version;",
            "require expected > self.version;",
            "require expected != self.version && self.version < 3;",
            "require expected != self.version && self.version < 4;",
            "require expected < self.version && self.version < 3;",
        ):
            rust_s, spock_s = self._sources()
            mutated = spock_s[CELL_WRITE_SPOCK].replace(
                "require expected != self.version;",
                replacement,
            )
            self.assertNotEqual(mutated, spock_s[CELL_WRITE_SPOCK])
            spock_s[CELL_WRITE_SPOCK] = mutated
            report = verify_correspondence_sources(rust_s, spock_s)
            self.assertFalse(report.ok, f"mutation to `{replacement}` survived")
            self.assertTrue(any("cell_write::reject" in e for e in report.errors), report.errors)

        for replacement in (
            "require expected == self.version || (expected < self.version && self.version < 4 && value == 2);",
            "require expected == self.version || (expected < self.version && self.version < 3);",
            "require expected < self.version && self.version < 3;",
        ):
            rust_s, spock_s = self._sources()
            mutated = spock_s[CELL_WRITE_SPOCK].replace(
                "require expected == self.version;",
                replacement,
            )
            self.assertNotEqual(mutated, spock_s[CELL_WRITE_SPOCK])
            spock_s[CELL_WRITE_SPOCK] = mutated
            report = verify_correspondence_sources(rust_s, spock_s)
            self.assertFalse(report.ok, f"write mutation to `{replacement}` survived")
            self.assertTrue(any("cell_write::write" in e for e in report.errors), report.errors)

    def test_mutation_false_and_on_timer_and_reactivity_guards_caught(self) -> None:
        rust_s, spock_s = self._sources()
        mutated = spock_s[HOSTED_TIMERS_SPOCK].replace(
            "require self.expiry.live && self.wake >= 0;",
            "require false && self.expiry.live && self.wake >= 0;",
        )
        self.assertNotEqual(mutated, spock_s[HOSTED_TIMERS_SPOCK])
        spock_s[HOSTED_TIMERS_SPOCK] = mutated
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("round" in e and "never fired" in e for e in report.errors), report.errors)

        rust_s, spock_s = self._sources()
        mutated = spock_s[REACTIVITY_SPOCK].replace(
            "require self.journal.len() < MAX_COMMITS;",
            "require false && self.journal.len() < MAX_COMMITS;",
        )
        self.assertNotEqual(mutated, spock_s[REACTIVITY_SPOCK])
        spock_s[REACTIVITY_SPOCK] = mutated
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("commit" in e and "never fired" in e for e in report.errors), report.errors)

    def test_mutation_trivial_witness_err_true_and_weak_specs_caught(self) -> None:
        rust_s, spock_s = self._sources()
        start = rust_s[PIPELINE_RS].index("pub fn witness_composed_commit_admits() -> bool {")
        rust_s[PIPELINE_RS] = (
            rust_s[PIPELINE_RS][:start]
            + "pub fn witness_composed_commit_admits() -> bool {\n    false\n}\n"
        )
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("witness_composed_commit_admits" in e for e in report.errors), report.errors)

        for replacement in ("Err(_) => true,", "Err(_) => false || true,"):
            rust_s, spock_s = self._sources()
            mutated = rust_s[PIPELINE_RS].replace("Err(_) => false,", replacement)
            self.assertNotEqual(mutated, rust_s[PIPELINE_RS])
            rust_s[PIPELINE_RS] = mutated
            report = verify_correspondence_sources(rust_s, spock_s)
            self.assertFalse(report.ok, f"mutation to `{replacement}` survived")
            self.assertTrue(any("Err(_)" in e for e in report.errors), report.errors)

        rust_s, spock_s = self._sources()
        mutated = rust_s[PIPELINE_RS].replace(
            "#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == true))]",
            "#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r ==> mask_subset(1u64, 3u64)))]",
        )
        self.assertNotEqual(mutated, rust_s[PIPELINE_RS])
        rust_s[PIPELINE_RS] = mutated
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("r == true" in e for e in report.errors), report.errors)

        rust_s, spock_s = self._sources()
        mutated = rust_s[PIPELINE_RS].replace(
            "        all_stages_admit_spec(input)\n",
            "        true || all_stages_admit_spec(input)\n",
        )
        self.assertNotEqual(mutated, rust_s[PIPELINE_RS])
        rust_s[PIPELINE_RS] = mutated
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("true ||" in e for e in report.errors), report.errors)

    def test_rust_mutation_inverting_ifc_or_disabling_gen_or_reversing_replay_caught(
        self,
    ) -> None:
        rust_s, spock_s = self._sources()
        rust_s[PIPELINE_RS] = rust_s[PIPELINE_RS].replace(
            "if !ifc_core::link_edge_visible(",
            "if ifc_core::link_edge_visible(",
        )
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("link_edge_visible" in e for e in report.errors), report.errors)

        rust_s, spock_s = self._sources()
        rust_s[PIPELINE_RS] = rust_s[PIPELINE_RS].replace(
            "if input.active_generation == 0_u64 || input.request_generation != input.active_generation {",
            "if input.active_generation == 0_u64 {",
        )
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("request_generation" in e for e in report.errors), report.errors)

        rust_s, spock_s = self._sources()
        mutated = rust_s[REPLAY_RS].replace(
            "            if same_call_identity(&identity, call, payloads) {\n"
            "                V2ReplayDecision::Replayed(record)\n"
            "            } else {\n"
            "                V2ReplayDecision::ReplayMismatch\n"
            "            }",
            "            if same_call_identity(&identity, call, payloads) {\n"
            "                V2ReplayDecision::ReplayMismatch\n"
            "            } else {\n"
            "                V2ReplayDecision::Replayed(record)\n"
            "            }",
        )
        self.assertNotEqual(mutated, rust_s[REPLAY_RS])
        rust_s[REPLAY_RS] = mutated
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("polarity" in e for e in report.errors), report.errors)

    def test_rust_mutation_deleting_refusal_arms_unmapped_variant_and_vacuous_specs(
        self,
    ) -> None:
        rust_s, spock_s = self._sources()
        rust_s[PIPELINE_RS] = rust_s[PIPELINE_RS].replace(
            "IfcStageRefusal::ClearanceDenied => ComposedCommitRefusal::IfcClearanceDenied,",
            "IfcStageRefusal::ClearanceDenied => ComposedCommitRefusal::ReadTokenRejected,",
        )
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("IfcClearanceDenied" in e for e in report.errors), report.errors)

        rust_s, spock_s = self._sources()
        rust_s[PIPELINE_RS] = rust_s[PIPELINE_RS].replace(
            "    VersionOverflow,\n}",
            "    VersionOverflow,\n    UnmodeledRefusal,\n}",
        )
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("UnmodeledRefusal" in e for e in report.errors), report.errors)

        rust_s, spock_s = self._sources()
        rust_s[SIGHT_RS] = rust_s[SIGHT_RS].replace(
            "result == call_written(puts@, call_type@, call@)",
            "true",
        )
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("vacuous" in e for e in report.errors), report.errors)

        rust_s, spock_s = self._sources()
        rust_s[TIMER_RS] = rust_s[TIMER_RS].replace(
            "covers_own_commit(head, commits, r)",
            "true",
        )
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("vacuous" in e for e in report.errors), report.errors)

    def test_spock_mutation_deleting_outcome_mutant_or_multi_fault_caught(self) -> None:
        rust_s, spock_s = self._sources()
        spock_s[COMPOSED_SPOCK] = spock_s[COMPOSED_SPOCK].replace("    | RefusedStaleLeader\n", "")
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("RefusedStaleLeader" in e for e in report.errors), report.errors)

        rust_s, spock_s = self._sources()
        block = (
            "model overwrite_pending_outbox_fault {\n"
            "    ..composed_safe;\n"
            "    const OVERWRITE_PENDING_OUTBOX = true;\n"
            "    expect = invariant(State::no_lost_outbox_entry);\n"
            "}\n"
        )
        mutated = spock_s[COMPOSED_SPOCK].replace(block, "")
        self.assertNotEqual(mutated, spock_s[COMPOSED_SPOCK])
        spock_s[COMPOSED_SPOCK] = mutated
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("no_lost_outbox_entry" in e for e in report.errors), report.errors)

        rust_s, spock_s = self._sources()
        spock_s[COMPOSED_SPOCK] = spock_s[COMPOSED_SPOCK].replace(
            "    const SKIP_OUTBOX_FENCE = true;\n",
            "    const SKIP_OUTBOX_FENCE = true;\n    const STALE_OUTBOX_PAYLOAD = true;\n",
        )
        report = verify_correspondence_sources(rust_s, spock_s)
        self.assertFalse(report.ok)
        self.assertTrue(any("exactly 1" in e for e in report.errors), report.errors)


if __name__ == "__main__":
    unittest.main()
