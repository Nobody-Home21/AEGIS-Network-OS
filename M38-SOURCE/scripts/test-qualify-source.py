#!/usr/bin/env python3
"""Synthetic regressions for source-gate evidence accounting, without Cargo."""
import json
from pathlib import Path
import runpy
import tempfile
import unittest


GATE = runpy.run_path(str(Path(__file__).with_name("qualify-source.py")))


class EvidenceTests(unittest.TestCase):
    def test_summary_preserves_ignored_case_without_claiming_native_execution(self):
        text = """running 2 tests
test policy_case ... ok
test native_gate ... ignored, isolated appliance guest required

test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s
"""
        result = GATE["parse_harness"](text, ["native_gate", "policy_case"], ["native_gate"])
        self.assertEqual((result["passed"], result["failed"], result["ignored"]), (1, 0, 1))
        self.assertEqual(result["ignored_tests"], [{"name": "native_gate", "reason": "isolated appliance guest required"}])
        self.assertEqual(result["result"], "PASS")

    def test_filtered_missing_duplicate_or_ambiguous_results_cannot_pass(self):
        text = "test a ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        for bad in [text.replace("0 filtered", "1 filtered"), text + text,
                    text.replace("test a", "test other"), text.replace("1 passed", "2 passed")]:
            with self.subTest(text=bad):
                with self.assertRaises(RuntimeError):
                    GATE["parse_harness"](bad, ["a"], [])
        with self.assertRaises(RuntimeError):
            GATE["parse_harness"]("", [], [])

    def test_ignored_case_set_must_match_the_separate_harness_inventory(self):
        text = "test n ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        with self.assertRaises(RuntimeError):
            GATE["parse_harness"](text, ["n"], [])

    def test_inventory_requires_matching_footer_and_unique_names(self):
        self.assertEqual(GATE["listed_tests"]("a: test\n\n1 test, 0 benchmarks\n"), ["a"])
        self.assertEqual(GATE["listed_tests"]("0 tests, 0 benchmarks\n"), [])
        for text in ["a: test\n", "a: test\n0 tests, 0 benchmarks\n",
                     "a: test\na: test\n2 tests, 0 benchmarks\n", "b: benchmark\n0 tests, 1 benchmark\n"]:
            with self.subTest(text=text), self.assertRaises(RuntimeError):
                GATE["listed_tests"](text)

    def test_empty_inventory_requires_explicit_libtest_footer_not_terse_silence(self):
        # Rust 1.100's real empty binary harness prints the first form with
        # --format=pretty and the second form with --format=terse.
        self.assertEqual(GATE["listed_tests"]("\n0 tests, 0 benchmarks\n"), [])
        with self.assertRaises(RuntimeError):
            GATE["listed_tests"]("")

    def test_artifact_matrix_uses_cargo_identity_and_rejects_incomplete_or_conflicting_output(self):
        manifest = Path("/diagnostic/Cargo.toml")
        artifact = {"reason": "compiler-artifact", "manifest_path": str(manifest),
                    "target": {"kind": ["test"], "name": "actual", "src_path": "/diagnostic/tests/actual.rs"},
                    "profile": {"test": True}, "executable": "/unusual/build/tree/test-binary"}
        finished = {"reason": "build-finished", "success": True}
        raw = "\n".join(map(json.dumps, [artifact, finished]))
        found = GATE["cargo_artifacts"](raw, manifest, True)
        self.assertEqual(found["test:actual"]["executable"], "/unusual/build/tree/test-binary")
        with self.assertRaises(RuntimeError):
            GATE["cargo_artifacts"](json.dumps(artifact), manifest, True)
        other = dict(artifact, executable="/another/binary")
        with self.assertRaises(RuntimeError):
            GATE["cargo_artifacts"]("\n".join(map(json.dumps, [artifact, other, finished])), manifest, True)

    def test_snapshot_detects_changed_added_removed_and_symlink_inputs(self):
        with tempfile.TemporaryDirectory(prefix="aegis-gate-synthetic-") as temporary:
            root = Path(temporary)
            (root / "Cargo.toml").write_text("synthetic fixture only\n")
            (root / "Cargo.lock").write_text("synthetic fixture only\n")
            (root / "tests").mkdir()
            fixture = root / "tests/input.json"
            fixture.write_text("old")
            original = GATE["snapshot"](root)
            fixture.write_text("new")
            self.assertEqual(GATE["changed_inputs"](original, GATE["snapshot"](root)), ["tests/input.json"])
            added = root / "tests/new.json"
            added.write_text("new")
            self.assertEqual(GATE["changed_inputs"](original, GATE["snapshot"](root)), ["tests/input.json", "tests/new.json"])
            fixture.unlink()
            self.assertIn("tests/input.json", GATE["changed_inputs"](original, GATE["snapshot"](root)))
            fixture.symlink_to(added)
            with self.assertRaises(OSError):
                GATE["snapshot"](root)


if __name__ == "__main__":
    unittest.main()
