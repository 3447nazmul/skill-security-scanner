"""Functional sandbox checks: syntax, suites, scrubbing, escapes."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "run_functional_tests.py")
EXAMPLES = os.path.join(ROOT, "examples")


def run_functional(directory, env=None, timeout=120):
    cmd = [sys.executable, SCRIPT, directory, "--timeout", str(timeout), "--json"]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, errors="replace", timeout=300, env=env)
    return proc.returncode, json.loads(proc.stdout)


class TestFunctional(unittest.TestCase):
    def test_clean_skill_passes_twice_stable(self):
        code, report = run_functional(os.path.join(EXAMPLES, "clean-skill"))
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["suite"]["status"], "PASS")
        self.assertTrue(report["suite"]["stable"])

    def test_no_suite_warns(self):
        code, report = run_functional(os.path.join(EXAMPLES, "injected-skill"))
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "WARN")
        self.assertEqual(report["suite"]["status"], "NO-SUITE")

    def test_syntax_error_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "broken.py"), "w", encoding="utf-8") as fh:
                fh.write("def oops(:\n")
            code, report = run_functional(tmp)
        self.assertEqual(code, 2)
        self.assertEqual(report["status"], "FAIL")
        self.assertTrue(any(e["status"] != "ok" for e in report["syntax"]))

    def test_secret_env_scrubbed(self):
        env = dict(os.environ)
        env["S4_TEST_TOKEN"] = "should-never-appear"
        env["S4_TEST_KEY"] = "should-never-appear"
        code, report = run_functional(os.path.join(EXAMPLES, "clean-skill"), env=env)
        self.assertIn("S4_TEST_TOKEN", report["scrubbed_env_vars"])
        self.assertIn("S4_TEST_KEY", report["scrubbed_env_vars"])

    def test_symlink_escape_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.symlink("/etc/passwd", os.path.join(tmp, "escape.txt"))
            code, report = run_functional(tmp)
        self.assertEqual(code, 2)
        self.assertEqual(report["status"], "FAIL")
        self.assertIn("symlink", report.get("error", ""))

    def test_failing_suite_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "tests"))
            with open(os.path.join(tmp, "tests", "test_bad.py"), "w", encoding="utf-8") as fh:
                fh.write("import unittest\n\n\nclass T(unittest.TestCase):\n"
                         "    def test_no(self):\n        self.assertTrue(False)\n")
            code, report = run_functional(tmp)
        self.assertEqual(code, 2)
        self.assertEqual(report["suite"]["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
