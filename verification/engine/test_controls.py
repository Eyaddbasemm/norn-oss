import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from controls import (
    EVOLUTION_CLI_PROFILE,
    EVOLUTION_ENGINE_PROFILE,
    RUNTIME_PROFILE,
    _cargo_test_command,
    parse_mode,
    resolve_norn_cell_library,
)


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
        self.assertEqual(parse_mode(["--engine-runtime"]), "engine-runtime")
        self.assertEqual(parse_mode(["--match-runtime"]), "match-runtime")
        self.assertEqual(parse_mode(["--batch-runtime"]), "batch-runtime")
        self.assertEqual(parse_mode(["--evolution-engine-runtime"]), "evolution-engine-runtime")
        self.assertEqual(parse_mode(["--evolution-cli-runtime"]), "evolution-cli-runtime")
        for invalid in (
            [],
            ["--all"],
            ["--runtime"],
            ["--unknown"],
            ["--evolution-runtime"],
            ["--formal", "--engine-runtime"],
            ["--engine-runtime", "--match-runtime"],
            ["--match-runtime", "--batch-runtime"],
            ["--engine-runtime", "--evolution-engine-runtime"],
            ["--evolution-engine-runtime", "--evolution-cli-runtime"],
            ["formal"],
            ["runtime"],
            ["engine-runtime"],
            ["evolution-engine-runtime"],
        ):
            with self.assertRaises(ValueError):
                parse_mode(invalid)


class CargoTestCommandTests(unittest.TestCase):
    def test_profile_parameter_and_no_run_flag(self):
        self.assertEqual(RUNTIME_PROFILE, "dev")
        self.assertEqual(EVOLUTION_ENGINE_PROFILE, "dev")
        self.assertIsNone(EVOLUTION_CLI_PROFILE)
        self.assertEqual(
            _cargo_test_command(("-p", "norn-cell", "--lib"), Path("/tmp/t"), profile="dev", no_run=True),
            ["cargo", "test", "--profile", "dev", "--no-run", "--locked", "-p", "norn-cell", "--lib", "--target-dir", "/tmp/t"],
        )
        self.assertEqual(
            _cargo_test_command(
                ("-p", "norn-cell", "--lib"),
                Path("/tmp/t"),
                profile="dev",
                tests=["a::b"],
            ),
            [
                "cargo", "test", "--profile", "dev", "--locked", "-p", "norn-cell", "--lib",
                "--target-dir", "/tmp/t", "--", "--exact", "a::b",
            ],
        )
        self.assertEqual(
            _cargo_test_command(("-p", "norn-cli", "--bin", "norn"), Path("/tmp/t"), profile=None, no_run=True),
            ["cargo", "test", "--no-run", "--locked", "-p", "norn-cli", "--bin", "norn", "--target-dir", "/tmp/t"],
        )


if __name__ == "__main__":
    unittest.main()
