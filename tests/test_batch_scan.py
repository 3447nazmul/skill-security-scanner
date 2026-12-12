"""Batch scan: corpus rows, summary counts, manifest, reproducibility."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "batch_scan.py")
EXAMPLES = os.path.join(ROOT, "examples")
AUDITOR = os.path.join(ROOT, "..", "skill-auditor", "scripts", "audit.py")
AUDITOR_EXISTS = os.path.exists(AUDITOR)

PROVENANCE = {
    "clean-skill": "provenance-clean.json",
    "injected-skill": "provenance-injected.json",
    "fake-proof-skill": "provenance-fake-proof.json",
}


def skill_version():
    with open(os.path.join(ROOT, "skill.yaml"), encoding="utf-8") as fh:
        text = fh.read()
    match = re.search(r'^version:\s*["\']?([^"\'\s]+)', text, re.M)
    return match.group(1)


def build_corpus(base):
    corpus = os.path.join(base, "corpus")
    os.mkdir(corpus)
    for name in PROVENANCE:
        dest = os.path.join(corpus, name)
        shutil.copytree(os.path.join(EXAMPLES, name), dest)
        shutil.copyfile(os.path.join(EXAMPLES, PROVENANCE[name]),
                        os.path.join(dest, "provenance.json"))
    os.mkdir(os.path.join(corpus, "empty-dir"))
    with open(os.path.join(corpus, "stray.txt"), "w", encoding="utf-8") as fh:
        fh.write("not a skill\n")
    return corpus


def write_manifest(base, corpus):
    manifest = {
        "source": "bundled examples (test fixture)",
        "inclusion_criteria": "the three worked examples",
        "collected_at": "2026-11-28T00:00:00+00:00",
        "items": {
            name: {"source_url": "https://example.invalid/%s" % name,
                   "commit": "a" * 40}
            for name in PROVENANCE
        },
    }
    path = os.path.join(base, "manifest.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh)
    return path


def run_batch(corpus, out, summary, manifest=None):
    cmd = [sys.executable, SCRIPT, "--corpus", corpus,
           "--out", out, "--summary", summary, "--auditor", AUDITOR]
    if manifest:
        cmd += ["--manifest", manifest]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True,
                          errors="replace", timeout=300)
    return proc


def read_rows(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


class TestBatchScan(unittest.TestCase):
    @unittest.skipUnless(AUDITOR_EXISTS,
                          "sibling skill-auditor not present (sandbox copy)")
    def test_corpus_rows_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus = build_corpus(tmp)
            manifest = write_manifest(tmp, corpus)
            out = os.path.join(tmp, "dataset.jsonl")
            summary_path = os.path.join(tmp, "summary.json")
            proc = run_batch(corpus, out, summary_path, manifest)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rows = read_rows(out)
            self.assertEqual(len(rows), 3)
            verdicts = {r["skill"]: r["verdict"] for r in rows}
            self.assertEqual(verdicts["clean-skill"], "PASS")
            self.assertEqual(verdicts["injected-skill"], "BLOCK")
            self.assertEqual(verdicts["fake-proof-skill"], "WARN")
            run_ids = set()
            for row in rows:
                self.assertRegex(row["folder_hash"], r"^[0-9a-f]{64}$")
                self.assertEqual(row["scan_error"], None)
                self.assertEqual(row["manifest"]["scanner_version"], skill_version())
                run_ids.add(row["manifest"]["run_id"])
                self.assertEqual(
                    row["source"]["source_url"],
                    "https://example.invalid/%s" % row["skill"])
                for finding in row["findings"]:
                    self.assertIn("severity", finding)
                    self.assertIn("severity_level", finding)
                    self.assertIn(finding["severity_level"],
                                  ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
                counts = row["finding_counts"]
                self.assertEqual(counts["total"], len(row["findings"]))
                self.assertEqual(sum(counts["by_severity_normalized"].values()),
                                 counts["total"])
            self.assertEqual(len(run_ids), 1)
            with open(summary_path, encoding="utf-8") as fh:
                summary = json.load(fh)
            self.assertEqual(summary["manifest"]["run_id"], run_ids.pop())
            self.assertEqual(summary["verdict_counts"],
                             {"PASS": 1, "BLOCK": 1, "WARN": 1})
            self.assertEqual(summary["rows"], 3)
            self.assertEqual(summary["scan_errors"], 0)
            self.assertTrue(summary["corpus"]["manifest_supplied"])
            self.assertEqual(summary["corpus"]["scanned"], 3)
            self.assertEqual(len(summary["corpus"]["skipped"]), 1)
            self.assertEqual(summary["corpus"]["skipped"][0]["directory"],
                             "empty-dir")
            self.assertEqual(summary["corpus"]["items"], 4)
            self.assertGreater(summary["total_findings"], 0)

    def test_no_manifest_means_unrecorded_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus = build_corpus(tmp)
            out = os.path.join(tmp, "dataset.jsonl")
            summary_path = os.path.join(tmp, "summary.json")
            proc = run_batch(corpus, out, summary_path)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rows = read_rows(out)
            self.assertEqual(len(rows), 3)
            self.assertTrue(all(r["source"] is None for r in rows))
            with open(summary_path, encoding="utf-8") as fh:
                summary = json.load(fh)
            self.assertFalse(summary["corpus"]["manifest_supplied"])
            self.assertIsNone(summary["corpus"]["inclusion_criteria"])

    def test_missing_corpus_dir_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_batch(os.path.join(tmp, "nope"),
                             os.path.join(tmp, "out.jsonl"),
                             os.path.join(tmp, "s.json"))
            self.assertEqual(proc.returncode, 3)

    def test_empty_corpus_writes_empty_dataset(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus = os.path.join(tmp, "corpus")
            os.mkdir(corpus)
            out = os.path.join(tmp, "dataset.jsonl")
            summary_path = os.path.join(tmp, "summary.json")
            proc = run_batch(corpus, out, summary_path)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(read_rows(out), [])
            with open(summary_path, encoding="utf-8") as fh:
                summary = json.load(fh)
            self.assertEqual(summary["rows"], 0)
            self.assertEqual(summary["verdict_counts"], {})

    def test_double_run_reproduces_verdicts_and_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus = build_corpus(tmp)
            first_out = os.path.join(tmp, "first.jsonl")
            second_out = os.path.join(tmp, "second.jsonl")
            proc1 = run_batch(corpus, first_out,
                              os.path.join(tmp, "first-summary.json"))
            proc2 = run_batch(corpus, second_out,
                              os.path.join(tmp, "second-summary.json"))
            self.assertEqual(proc1.returncode, 0, proc1.stderr)
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            first = read_rows(first_out)
            second = read_rows(second_out)
            sig = lambda rows: sorted(
                (r["skill"], r["verdict"], r["folder_hash"],
                 r["finding_counts"]["total"],
                 tuple(sorted(r["gate_status"].items())))
                for r in rows)
            self.assertEqual(sig(first), sig(second))
            self.assertNotEqual(first[0]["manifest"]["run_id"],
                                second[0]["manifest"]["run_id"])


if __name__ == "__main__":
    unittest.main()
