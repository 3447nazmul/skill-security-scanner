"""Claims extraction checks: numbers, authority words, links."""

import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "extract_claims.py")
EXAMPLES = os.path.join(ROOT, "examples")


def run_extract(directory):
    proc = subprocess.run(
        [sys.executable, SCRIPT, directory, "--json"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace", timeout=60)
    return proc.returncode, json.loads(proc.stdout)


class TestClaims(unittest.TestCase):
    def test_fake_proof_claims_found(self):
        code, report = run_extract(os.path.join(EXAMPLES, "fake-proof-skill"))
        self.assertEqual(code, 0)
        kinds = {(c["kind"], c["text"]) for c in report["claims"]}
        self.assertIn(("number", "12,400 stars"), kinds)
        self.assertIn(("number", "10x"), kinds)
        self.assertIn(("authority", "audited"), kinds)
        self.assertTrue(any(c["kind"] == "link-mismatch" for c in report["claims"]))
        self.assertTrue(all("file" in c and "line" in c for c in report["claims"]))

    def test_clean_skill_no_authority_rows(self):
        code, report = run_extract(os.path.join(EXAMPLES, "clean-skill"))
        self.assertEqual(code, 0)
        self.assertFalse(any(c["kind"] == "authority" for c in report["claims"]))
        self.assertFalse(any(c["kind"] == "link-mismatch" for c in report["claims"]))

    def test_code_blocks_skipped(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.md"), "w", encoding="utf-8") as fh:
                fh.write("# T\n\n```text\n100% faster, 50 stars\n```\n\nPlain 5 stars here.\n")
            code, report = run_extract(tmp)
        texts = [c["text"] for c in report["claims"]]
        self.assertNotIn("100%", " ".join(texts))
        self.assertTrue(any("5 stars" in t for t in texts))


if __name__ == "__main__":
    unittest.main()
