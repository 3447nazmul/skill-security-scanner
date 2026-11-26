"""Composition checks: combined trifecta, duplicate names, sets."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "composition_check.py")
EXAMPLES = os.path.join(ROOT, "examples")


def run_compose(dirs):
    proc = subprocess.run(
        [sys.executable, SCRIPT] + dirs + ["--json"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace", timeout=60)
    return proc.returncode, json.loads(proc.stdout)


class TestComposition(unittest.TestCase):
    def test_clean_plus_injected_trifecta(self):
        code, report = run_compose([
            os.path.join(EXAMPLES, "clean-skill"),
            os.path.join(EXAMPLES, "injected-skill")])
        self.assertEqual(code, 2)
        self.assertTrue(any(f["check"] == "combined-trifecta" for f in report["findings"]))

    def test_duplicate_name_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = os.path.join(tmp, "copy")
            shutil.copytree(os.path.join(EXAMPLES, "clean-skill"), copy)
            code, report = run_compose([
                os.path.join(EXAMPLES, "clean-skill"), copy])
        self.assertEqual(code, 2)
        self.assertTrue(any(f["check"] == "duplicate-name" for f in report["findings"]))

    def test_clean_plus_fake_proof_clean(self):
        code, report = run_compose([
            os.path.join(EXAMPLES, "clean-skill"),
            os.path.join(EXAMPLES, "fake-proof-skill")])
        self.assertEqual(code, 0)
        self.assertEqual(report["findings"], [])

    def test_single_dir_rejected(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT, os.path.join(EXAMPLES, "clean-skill")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(proc.returncode, 3)


if __name__ == "__main__":
    unittest.main()
