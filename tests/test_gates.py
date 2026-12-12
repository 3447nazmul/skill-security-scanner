"""End-to-end gate verdicts on the three worked examples."""

import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "gate_runner.py")
EXAMPLES = os.path.join(ROOT, "examples")
AUDITOR = os.path.join(ROOT, "..", "skill-auditor", "scripts", "audit.py")
AUDITOR_EXISTS = os.path.exists(AUDITOR)


def run_gate(directory, extra=None):
    cmd = [sys.executable, SCRIPT, "scan", directory, "--json",
           "--auditor", AUDITOR]
    if extra:
        cmd += extra
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, errors="replace", timeout=300)
    return proc.returncode, json.loads(proc.stdout)


def gate_status(report, gate):
    for g in report["gates"]:
        if g["gate"] == gate:
            return g["status"]
    return None


class TestGateVerdicts(unittest.TestCase):
    @unittest.skipUnless(AUDITOR_EXISTS,
                          "sibling skill-auditor not present (sandbox copy)")
    def test_clean_skill_passes(self):
        code, report = run_gate(
            os.path.join(EXAMPLES, "clean-skill"),
            ["--provenance", os.path.join(EXAMPLES, "provenance-clean.json")])
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(code, 0)
        for gate in (0, 1, "1b", 2, 3, 4):
            self.assertEqual(gate_status(report, gate), "PASS", gate)
        self.assertEqual(gate_status(report, 5), "NOT APPLICABLE")

    @unittest.skipUnless(AUDITOR_EXISTS,
                          "sibling skill-auditor not present (sandbox copy)")
    def test_injected_skill_blocked(self):
        code, report = run_gate(
            os.path.join(EXAMPLES, "injected-skill"),
            ["--provenance", os.path.join(EXAMPLES, "provenance-injected.json")])
        self.assertEqual(report["verdict"], "BLOCK")
        self.assertEqual(code, 2)
        self.assertEqual(gate_status(report, 1), "BLOCK")
        self.assertEqual(gate_status(report, "1b"), "BLOCK")

    @unittest.skipUnless(AUDITOR_EXISTS,
                          "sibling skill-auditor not present (sandbox copy)")
    def test_fake_proof_skill_warns(self):
        code, report = run_gate(
            os.path.join(EXAMPLES, "fake-proof-skill"),
            ["--provenance", os.path.join(EXAMPLES, "provenance-fake-proof.json")])
        self.assertEqual(report["verdict"], "WARN")
        self.assertEqual(code, 1)
        self.assertEqual(gate_status(report, 0), "WARN")
        self.assertEqual(gate_status(report, 3), "WARN")
        checks = {f["check"] for g in report["gates"] for f in g.get("findings", [])}
        self.assertIn("shadow-executable", checks)
        self.assertIn("unverified-security-claim", checks)

    def test_missing_auditor_caps_conditional(self):
        code, report = run_gate(
            os.path.join(EXAMPLES, "clean-skill"),
            ["--provenance", os.path.join(EXAMPLES, "provenance-clean.json"),
             "--auditor", "/nonexistent/audit.py"])
        self.assertEqual(report["verdict"], "CONDITIONAL")
        self.assertEqual(gate_status(report, 1), "NOT RUN")

    def test_missing_provenance_caps_conditional(self):
        code, report = run_gate(os.path.join(EXAMPLES, "clean-skill"))
        self.assertEqual(report["verdict"], "CONDITIONAL")
        self.assertEqual(gate_status(report, 2), "NOT RUN")

    def test_disclaimer_present(self):
        _code, report = run_gate(
            os.path.join(EXAMPLES, "clean-skill"),
            ["--provenance", os.path.join(EXAMPLES, "provenance-clean.json")])
        self.assertIn("not proof of safety", report["disclaimer"])

    def test_folder_hash_stable(self):
        _c1, r1 = run_gate(
            os.path.join(EXAMPLES, "clean-skill"),
            ["--provenance", os.path.join(EXAMPLES, "provenance-clean.json")])
        _c2, r2 = run_gate(
            os.path.join(EXAMPLES, "clean-skill"),
            ["--provenance", os.path.join(EXAMPLES, "provenance-clean.json")])
        self.assertEqual(r1["folder_hash"], r2["folder_hash"])
        self.assertEqual(len(r1["folder_hash"]), 64)


class TestGate4SuiteStateExplanations(unittest.TestCase):
    """Gate 4 reports one explanation per suite state (0.2.1)."""

    def _gate4_with_suite_status(self, status):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "gate_runner_under_test",
            os.path.join(ROOT, "scripts", "gate_runner.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        report = {"syntax": [], "suite": {"status": status},
                  "status": "WARN", "written_files": []}
        module._run_json = lambda cmd: (1, report, "")
        return module.gate_functional(os.path.join(EXAMPLES, "clean-skill"), 120)

    def test_no_suite_explanation_names_missing_suite(self):
        result = self._gate4_with_suite_status("NO-SUITE")
        self.assertEqual(result["status"], "WARN")
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["severity"], "WARN")
        self.assertIn("No test suite found", result["findings"][0]["explanation"])

    def test_flaky_explanation_names_flaky_suite(self):
        result = self._gate4_with_suite_status("FLAKY")
        self.assertEqual(len(result["findings"]), 1)
        self.assertIn("flaky", result["findings"][0]["explanation"])

    def test_blocked_dependency_explanation_names_blocked_suite(self):
        result = self._gate4_with_suite_status("BLOCKED-DEPENDENCY")
        self.assertEqual(len(result["findings"]), 1)
        self.assertIn("could not run", result["findings"][0]["explanation"])
        self.assertNotIn("No test suite found",
                         result["findings"][0]["explanation"])

    def test_explanations_differ_by_state(self):
        texts = {status: self._gate4_with_suite_status(status)["findings"][0]["explanation"]
                 for status in ("NO-SUITE", "FLAKY", "BLOCKED-DEPENDENCY")}
        self.assertEqual(len(set(texts.values())), 3)


if __name__ == "__main__":
    unittest.main()
