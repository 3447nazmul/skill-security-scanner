"""Severity normalization: mapping table, fallback, CLI."""

import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
SCRIPT = os.path.join(SCRIPTS, "severity.py")

sys.path.insert(0, SCRIPTS)
from severity import normalize, known, LEVELS, rubric  # noqa: E402


class TestSeverityLevels(unittest.TestCase):
    def test_levels_order(self):
        self.assertEqual(LEVELS, ("CRITICAL", "HIGH", "MEDIUM", "LOW"))

    def test_native_scale_passes_through(self):
        for gate in (1, "1b"):
            self.assertEqual(normalize(gate, "CRITICAL"), "CRITICAL")
            self.assertEqual(normalize(gate, "HIGH"), "HIGH")
            self.assertEqual(normalize(gate, "MEDIUM"), "MEDIUM")
            self.assertEqual(normalize(gate, "LOW"), "LOW")

    def test_block_warn_mapping_for_coarse_gates(self):
        for gate in (0, 2, 3, 4, 5):
            self.assertEqual(normalize(gate, "BLOCK"), "HIGH")
            self.assertEqual(normalize(gate, "WARN"), "MEDIUM")
            self.assertEqual(normalize(gate, "WARNING"), "MEDIUM")
            self.assertEqual(normalize(gate, "FAIL"), "HIGH")

    def test_case_and_whitespace_tolerant(self):
        self.assertEqual(normalize(1, "critical"), "CRITICAL")
        self.assertEqual(normalize(1, "  warn "), "MEDIUM")

    def test_unknown_falls_back_to_medium(self):
        self.assertEqual(normalize(1, "BOGUS"), "MEDIUM")
        self.assertEqual(normalize(0, ""), "MEDIUM")
        self.assertFalse(known("BOGUS"))
        self.assertFalse(known(""))
        self.assertTrue(known("HIGH"))
        self.assertTrue(known("BLOCK"))

    def test_rubric_covers_every_level(self):
        table = rubric()
        levels = {entry["level"] for entry in table}
        self.assertEqual(levels, set(LEVELS))
        self.assertIn({"native": "CRITICAL", "level": "CRITICAL"}, table)
        self.assertIn({"native": "BLOCK", "level": "HIGH"}, table)


class TestSeverityCli(unittest.TestCase):
    def test_cli_maps_one_severity(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--gate", "1",
             "--severity", "CRITICAL"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=60)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "CRITICAL")

    def test_cli_list_is_json(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--list"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=60)
        self.assertEqual(proc.returncode, 0)
        table = json.loads(proc.stdout)
        self.assertTrue(any(e["native"] == "WARN" and e["level"] == "MEDIUM"
                            for e in table))

    def test_cli_missing_severity_errors(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=60)
        self.assertEqual(proc.returncode, 3)


if __name__ == "__main__":
    unittest.main()
