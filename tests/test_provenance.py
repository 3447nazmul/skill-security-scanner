"""Provenance gate checks: pins, names, typosquats, completeness."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "provenance_check.py")
KNOWN = os.path.join(ROOT, "references", "known-names.txt")

RECORD = {
    "source_url": "https://github.com/example/example-skill",
    "claimed_publisher": "Example",
    "known_host": "github.com",
    "commit_sha": "0123456789abcdef0123456789abcdef01234567",
    "license": "MIT",
}


def make_skill(tmp, front_name, yaml_name=None, with_license=True):
    """Build a skill dir named after the skill, so the directory
    name agrees with the frontmatter name by construction."""
    skill_dir = os.path.join(tmp, front_name)
    os.makedirs(skill_dir, exist_ok=True)
    with open(os.path.join(skill_dir, "SKILL.md"), "w", encoding="utf-8") as fh:
        fh.write("---\nname: %s\ndescription: \"Example.\"\n---\n\n# Example\n" % front_name)
    with open(os.path.join(skill_dir, "skill.yaml"), "w", encoding="utf-8") as fh:
        fh.write("name: \"%s\"\n" % (yaml_name or front_name))
    if with_license:
        with open(os.path.join(skill_dir, "LICENSE"), "w", encoding="utf-8") as fh:
            fh.write("MIT License\n")
    return skill_dir


def run_check(skill_dir, record):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(record, fh)
        record_path = fh.name
    try:
        proc = subprocess.run(
            [sys.executable, SCRIPT, skill_dir, "--record", record_path,
             "--known-names", KNOWN, "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="replace", timeout=60)
        return proc.returncode, json.loads(proc.stdout)
    finally:
        os.unlink(record_path)


class TestProvenance(unittest.TestCase):
    def test_clean_record_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = make_skill(tmp, "example-skill")
            code, report = run_check(skill_dir, RECORD)
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "PASS")

    def test_short_sha_warns(self):
        record = dict(RECORD, commit_sha="abc123")
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = make_skill(tmp, "example-skill")
            code, report = run_check(skill_dir, record)
        self.assertEqual(code, 1)
        self.assertTrue(any(f["check"] == "pin-format" for f in report["findings"]))

    def test_missing_field_conditional(self):
        record = {k: v for k, v in RECORD.items() if k != "license"}
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = make_skill(tmp, "example-skill")
            code, report = run_check(skill_dir, record)
        self.assertEqual(code, 2)
        self.assertEqual(report["status"], "CONDITIONAL")

    def test_typosquat_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = make_skill(tmp, "skil-auditor")
            code, report = run_check(skill_dir, RECORD)
        self.assertEqual(code, 2)
        self.assertTrue(any(f["check"] == "typosquat" for f in report["findings"]))

    def test_name_mismatch_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = make_skill(tmp, "alpha-skill", yaml_name="beta-skill")
            code, report = run_check(skill_dir, RECORD)
        self.assertEqual(code, 1)
        self.assertTrue(any(f["check"] == "name-agreement" for f in report["findings"]))

    def test_missing_license_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = make_skill(tmp, "example-skill", with_license=False)
            code, report = run_check(skill_dir, RECORD)
        self.assertEqual(code, 1)
        self.assertTrue(any(f["check"] == "license" for f in report["findings"]))

    def test_host_mismatch_flagged(self):
        record = dict(RECORD, source_url="https://evil.example.invalid/x")
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = make_skill(tmp, "example-skill")
            code, report = run_check(skill_dir, record)
        self.assertEqual(code, 2)
        self.assertTrue(any(f["check"] == "source-host" for f in report["findings"]))


if __name__ == "__main__":
    unittest.main()
