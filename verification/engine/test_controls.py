import itertools
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from controls import parse_mode, resolve_norn_cell_library, runtime_cargo_env


def artifact(name, *filenames):
    return json.dumps({
        "reason": "compiler-artifact",
        "target": {"name": name},
        "filenames": [str(path) for path in filenames],
    })


class ResolveNornCellLibraryTests(unittest.TestCase):
    def test_stops_when_no_library_is_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            other = root / "libnorn_ir-1.rlib"
            other.write_bytes(b"")
            meta = root / "libnorn_cell-1.rmeta"
            meta.write_bytes(b"")
            stdout = "\n".join([
                json.dumps({"reason": "build-finished", "success": True}),
                artifact("norn_ir", other),
                artifact("norn_cell", meta),
            ])
            with self.assertRaisesRegex(ValueError, "missing norn_cell rlib artifact"):
                resolve_norn_cell_library(stdout)

    def test_stops_when_more_than_one_library_is_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = root / "libnorn_cell-a.rlib"
            second = root / "libnorn_cell-b.rlib"
            first.write_bytes(b"a")
            second.write_bytes(b"b")
            stdout = "\n".join([
                artifact("norn-cell", first),
                artifact("norn_cell", second),
            ])
            with self.assertRaisesRegex(ValueError, "ambiguous norn_cell artifacts"):
                resolve_norn_cell_library(stdout)

    def test_accepts_one_library_and_same_file_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deps = root / "deps"
            deps.mkdir()
            rlib = root / "libnorn_cell.rlib"
            rlib.write_bytes(b"cell")
            linked = deps / "libnorn_cell-hash.rlib"
            os.link(rlib, linked)
            dep = deps / "libnorn_ir-hash.rmeta"
            dep.write_bytes(b"ir")
            stdout = "\n".join([
                artifact("norn_ir", dep),
                artifact("norn_cell", rlib),
                artifact("norn-cell", linked),
            ])
            library, search = resolve_norn_cell_library(stdout)
            self.assertTrue(library.samefile(rlib))
            self.assertEqual(
                search,
                ["-L", f"dependency={root}", "-L", f"dependency={deps}"],
            )


class ParseModeTests(unittest.TestCase):
    def test_accepts_known_modes_and_rejects_unknown_flags(self):
        self.assertEqual(parse_mode(["--formal"]), "formal")
        self.assertEqual(parse_mode(["--runtime"]), "runtime")
        self.assertEqual(parse_mode(["--evolution-engine-runtime"]), "evolution-engine-runtime")
        self.assertEqual(parse_mode(["--evolution-cli-runtime"]), "evolution-cli-runtime")
        for invalid in (
            [],
            ["--all"],
            ["--unknown"],
            ["--evolution-runtime"],
            ["--formal", "--runtime"],
            ["--runtime", "--evolution-engine-runtime"],
            ["--evolution-engine-runtime", "--evolution-cli-runtime"],
            ["formal"],
            ["evolution-engine-runtime"],
        ):
            with self.assertRaises(ValueError):
                parse_mode(invalid)


class RuntimeCargoEnvTests(unittest.TestCase):
    def test_all_cache_and_debug_combinations(self):
        seen_reports = set()
        for (
            incremental_in,
            remote_url,
            cache_dir,
            rustc_wrapper,
            reports_dir,
            include_test_debug,
            set_debug,
        ) in itertools.product(
            (None, "", "0", "1"),
            (None, "", "s3://bucket/mbx-oss"),
            (None, "", "/tmp/mbx"),
            (None, "", "/usr/local/bin/sccache"),
            (None, "/tmp/mbx-reports"),
            (False, True),
            (False, True),
        ):
            source = {"PATH": "/usr/bin"}
            if incremental_in is not None:
                source["CARGO_INCREMENTAL"] = incremental_in
            if remote_url is not None:
                source["MBX_REMOTE_URL"] = remote_url
            if cache_dir is not None:
                source["MBX_CACHE_DIR"] = cache_dir
            if rustc_wrapper is not None:
                source["RUSTC_WRAPPER"] = rustc_wrapper
            if reports_dir is not None:
                source["NORN_CI_MBX_REPORTS"] = reports_dir
            snapshot = dict(source)

            env = runtime_cargo_env(
                source,
                include_test_debug=include_test_debug,
                set_debug=set_debug,
                report_label="suite_run",
            )
            self.assertEqual(source, snapshot)

            cache_active = bool(remote_url or cache_dir or rustc_wrapper)
            if set_debug:
                expected_inc = "0" if cache_active else (incremental_in or "1")
                self.assertEqual(env["CARGO_INCREMENTAL"], expected_inc)
                self.assertEqual(env["CARGO_PROFILE_DEV_DEBUG"], "0")
                if include_test_debug:
                    self.assertEqual(env["CARGO_PROFILE_TEST_DEBUG"], "0")
                else:
                    self.assertNotIn("CARGO_PROFILE_TEST_DEBUG", env)
            else:
                self.assertNotIn("CARGO_PROFILE_DEV_DEBUG", env)
                self.assertNotIn("CARGO_PROFILE_TEST_DEBUG", env)
                if cache_active:
                    self.assertEqual(env["CARGO_INCREMENTAL"], "0")
                elif incremental_in is None:
                    self.assertNotIn("CARGO_INCREMENTAL", env)
                else:
                    self.assertEqual(env["CARGO_INCREMENTAL"], incremental_in)

            if reports_dir is not None:
                report_path = env["MBX_STATS_REPORT"]
                self.assertRegex(report_path, r"^/tmp/mbx-reports/suite-run\.\d+\.json$")
                self.assertNotIn(report_path, seen_reports)
                seen_reports.add(report_path)
            else:
                self.assertNotIn("MBX_STATS_REPORT", env)


if __name__ == "__main__":
    unittest.main()
