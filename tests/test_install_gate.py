"""Install lifecycle checks: manifest, approve, install, verify, log."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "install_gate.py")
EXAMPLE = os.path.join(ROOT, "examples", "clean-skill")


def run_gate(*args):
    proc = subprocess.run(
        [sys.executable, SCRIPT] + list(args),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace", timeout=60)
    return proc


class TestInstallGate(unittest.TestCase):
    def test_manifest_stable(self):
        out1 = run_gate("manifest", EXAMPLE, "--json").stdout
        out2 = run_gate("manifest", EXAMPLE, "--json").stdout
        m1, m2 = json.loads(out1), json.loads(out2)
        self.assertEqual(m1["folder_hash"], m2["folder_hash"])
        self.assertEqual(len(m1["folder_hash"]), 64)
        self.assertGreater(m1["file_count"], 0)

    def test_approve_install_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            approval = os.path.join(tmp, "approval.json")
            proc = run_gate("approve", EXAMPLE, "--by", "Tester",
                            "--verdict", "PASS", "--out", approval)
            self.assertEqual(proc.returncode, 0)
            target = os.path.join(tmp, "installed")
            log = os.path.join(tmp, "audit.log.jsonl")
            proc = run_gate("install", EXAMPLE, "--to", target,
                            "--approval", approval, "--log", log)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(os.path.isfile(os.path.join(target, "skills.lock.json")))
            proc = run_gate("verify", "--lock", os.path.join(target, "skills.lock.json"),
                            "--dir", target)
            self.assertEqual(proc.returncode, 0)

    def test_tamper_detected_as_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            approval = os.path.join(tmp, "approval.json")
            run_gate("approve", EXAMPLE, "--by", "Tester", "--verdict", "PASS", "--out", approval)
            target = os.path.join(tmp, "installed")
            run_gate("install", EXAMPLE, "--to", target, "--approval", approval,
                     "--log", os.path.join(tmp, "audit.log.jsonl"))
            with open(os.path.join(target, "SKILL.md"), "a", encoding="utf-8") as fh:
                fh.write("\nTampered.\n")
            proc = run_gate("verify", "--lock", os.path.join(target, "skills.lock.json"),
                            "--dir", target, "--json")
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertTrue(report["drift"])
            self.assertIn("SKILL.md", report["changed"])

    def test_approval_bound_to_exact_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            approval = os.path.join(tmp, "approval.json")
            run_gate("approve", EXAMPLE, "--by", "Tester", "--verdict", "PASS", "--out", approval)
            other = os.path.join(tmp, "other")
            os.makedirs(other)
            with open(os.path.join(other, "SKILL.md"), "w", encoding="utf-8") as fh:
                fh.write("Different content.\n")
            proc = run_gate("install", other, "--to", os.path.join(tmp, "t"),
                            "--approval", approval)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("hash mismatch", proc.stderr)

    def test_expired_approval_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            approval = os.path.join(tmp, "approval.json")
            run_gate("approve", EXAMPLE, "--by", "Tester", "--verdict", "PASS", "--out", approval)
            with open(approval, encoding="utf-8") as fh:
                data = json.load(fh)
            data["expires_at"] = "2020-01-01T00:00:00Z"
            with open(approval, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            proc = run_gate("install", EXAMPLE, "--to", os.path.join(tmp, "t"),
                            "--approval", approval)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("expired", proc.stderr)

    def test_audit_log_hash_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "audit.log.jsonl")
            approval = os.path.join(tmp, "approval.json")
            run_gate("approve", EXAMPLE, "--by", "Tester", "--verdict", "PASS", "--out", approval)
            run_gate("install", EXAMPLE, "--to", os.path.join(tmp, "t1"),
                     "--approval", approval, "--log", log)
            run_gate("install", EXAMPLE, "--to", os.path.join(tmp, "t2"),
                     "--approval", approval, "--log", log)
            with open(log, encoding="utf-8") as fh:
                lines = [json.loads(ln) for ln in fh if ln.strip()]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[1]["prev_hash"], lines[0]["entry_hash"])

    def test_block_verdict_never_approved(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_gate("approve", EXAMPLE, "--by", "Tester",
                            "--verdict", "BLOCK",
                            "--out", os.path.join(tmp, "approval.json"))
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
