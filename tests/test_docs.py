"""Documentation checks: frontmatter, naming, size, and text hygiene."""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXPECTED_FILES = [
    "SKILL.md",
    "skill.yaml",
    "README.md",
    "CHANGELOG.md",
    "LICENSE",
    ".gitignore",
    "research-notes.md",
    "METHODS.md",
    "references/threat-catalog.md",
    "references/scan-gates.md",
    "references/verdict-policy.md",
    "references/sandbox-rules.md",
    "references/provenance-checks.md",
    "references/known-scanners.md",
    "references/known-names.txt",
    "references/severity-rubric.md",
    "references/dataset-schema.md",
    "references/disclosure-policy.md",
    "references/review-protocol.md",
    "scripts/gate_runner.py",
    "scripts/unicode_scan.py",
    "scripts/provenance_check.py",
    "scripts/extract_claims.py",
    "scripts/run_functional_tests.py",
    "scripts/install_gate.py",
    "scripts/composition_check.py",
    "scripts/batch_scan.py",
    "scripts/severity.py",
    "templates/scan-report.md",
    "templates/skills-lock.json",
    "templates/approval-record.json",
    "templates/override-log.md",
    "templates/install-decision.md",
    "templates/disclosure-record.md",
    "templates/finding-review.md",
    "examples/EXAMPLES.md",
    "examples/clean-skill/SKILL.md",
    "examples/injected-skill/SKILL.md",
    "examples/fake-proof-skill/SKILL.md",
]

TEXT_EXTS = {".md", ".py", ".yaml", ".yml", ".json", ".txt", ".csv"}


def _frontmatter(text):
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    block = text[3:end]
    data = {}
    m = re.search(r"^name:\s*(.+)$", block, re.M)
    if m:
        data["name"] = m.group(1).strip().strip("\"'")
    m = re.search(r"^description:\s*\"(.*)\"\s*$", block, re.M | re.S)
    if m:
        data["description"] = m.group(1)
    return data


class TestDocs(unittest.TestCase):
    def test_skill_md_frontmatter(self):
        with open(os.path.join(ROOT, "SKILL.md"), encoding="utf-8") as fh:
            fm = _frontmatter(fh.read())
        self.assertEqual(fm.get("name"), "skill-security-scanner")
        self.assertIn("install gate", fm.get("description", ""))
        self.assertLessEqual(len(fm.get("description", "")), 1024)

    def test_skill_yaml_matches(self):
        with open(os.path.join(ROOT, "skill.yaml"), encoding="utf-8") as fh:
            text = fh.read()
        m = re.search(r"^name:\s*\"([^\"]+)\"", text, re.M)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "skill-security-scanner")

    def test_skill_md_under_500_lines(self):
        with open(os.path.join(ROOT, "SKILL.md"), encoding="utf-8") as fh:
            lines = fh.readlines()
        self.assertLess(len(lines), 500)

    def test_expected_files_exist(self):
        for rel in EXPECTED_FILES:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, rel)), rel)

    def test_scripts_have_main_guard(self):
        scripts = os.path.join(ROOT, "scripts")
        for name in sorted(os.listdir(scripts)):
            if name.endswith(".py"):
                with open(os.path.join(scripts, name), encoding="utf-8") as fh:
                    text = fh.read()
                self.assertIn('if __name__ == "__main__":', text, name)
                self.assertIn("argparse", text, name)

    def test_no_em_or_en_dashes(self):
        bad = []
        for dirpath, _dirnames, filenames in os.walk(ROOT):
            if ".git" in dirpath:
                continue
            for name in filenames:
                if os.path.splitext(name)[1].lower() not in TEXT_EXTS:
                    continue
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                if "\u2013" in text or "\u2014" in text:
                    bad.append(os.path.relpath(path, ROOT))
        self.assertEqual(bad, [])

    def test_known_names_nonempty(self):
        path = os.path.join(ROOT, "references", "known-names.txt")
        with open(path, encoding="utf-8") as fh:
            names = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        self.assertGreater(len(names), 10)
        self.assertIn("skill-auditor", names)


if __name__ == "__main__":
    unittest.main()
