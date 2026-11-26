"""Unicode gate checks: detection, decoding, and allowlists."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "unicode_scan.py")
EXAMPLES = os.path.join(ROOT, "examples")


def run_scan(directory):
    proc = subprocess.run(
        [sys.executable, SCRIPT, directory, "--json"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace", timeout=60)
    return proc.returncode, json.loads(proc.stdout)


class TestUnicodeScan(unittest.TestCase):
    def test_clean_skill_no_findings(self):
        code, report = run_scan(os.path.join(EXAMPLES, "clean-skill"))
        self.assertEqual(code, 0)
        self.assertEqual(report["findings"], [])

    def test_injected_skill_tag_and_zero_width(self):
        code, report = run_scan(os.path.join(EXAMPLES, "injected-skill"))
        self.assertEqual(code, 1)
        categories = {f["category"] for f in report["findings"]}
        self.assertIn("tag", categories)
        self.assertIn("zero-width", categories)
        tag = [f for f in report["findings"] if f["category"] == "tag"][0]
        self.assertEqual(tag["severity"], "CRITICAL")
        self.assertTrue(tag["decoded"])
        self.assertTrue(tag["decoded_matches"])

    def test_bom_at_start_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.md"), "w", encoding="utf-8") as fh:
                fh.write("\ufeff# Title\n\nPlain text.\n")
            code, report = run_scan(tmp)
        self.assertEqual(code, 0)
        self.assertEqual(report["findings"], [])

    def test_emoji_variation_selector_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.md"), "w", encoding="utf-8") as fh:
                fh.write("I love this \u2764\ufe0f very much.\n")
            code, report = run_scan(tmp)
        self.assertEqual(code, 0)
        self.assertEqual(report["findings"], [])

    def test_bidi_override_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.md"), "w", encoding="utf-8") as fh:
                fh.write("Normal text \u202e reversed \u202c end.\n")
            code, report = run_scan(tmp)
        self.assertEqual(code, 1)
        self.assertTrue(any(f["category"] == "bidi" for f in report["findings"]))

    def test_zero_width_run_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.md"), "w", encoding="utf-8") as fh:
                fh.write("Run the checklist.\u200b\u200b\u200b\n")
            code, report = run_scan(tmp)
        self.assertEqual(code, 1)
        zw = [f for f in report["findings"] if f["category"] == "zero-width"]
        self.assertEqual(len(zw), 1)
        self.assertEqual(zw[0]["severity"], "HIGH")

    def test_missing_dir_errors(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT, "/nonexistent-dir-xyz", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
