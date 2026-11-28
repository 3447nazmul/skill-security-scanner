#!/usr/bin/env python3
"""Scan a corpus of skills and write a research dataset.

Each immediate subdirectory of the corpus directory that contains
a SKILL.md file is one corpus item. Every item is scanned by
invoking gate_runner.py as a subprocess with the same gates and
the same verdict rules as a single scan, so a dataset row never
differs from what a single scan of the same bytes reports. One
JSONL row is written per item, plus one summary JSON. The row and
summary schemas are documented in references/dataset-schema.md.

A corpus manifest (JSON) records where the corpus came from: its
source, its inclusion criteria, the collection date, and the
source URL plus commit for each item. When no manifest is
supplied, the summary records that fact plainly: source and
inclusion criteria are unrecorded, and the dataset must not be
presented as a sampled corpus. Per-item provenance records are
used when <skill>/provenance.json exists; otherwise Gate 2 is
NOT RUN, exactly as in a single scan, and the row says so.

Nothing from a scanned skill is ever executed except by Gate 4,
in its own sandbox copy, as in a single scan. All logic is
stdlib-only. No network calls.

Usage:
    python3 batch_scan.py --corpus <dir> --out <dataset.jsonl>
        [--summary <summary.json>] [--manifest <corpus-manifest.json>]
        [--auditor PATH] [--known-names FILE] [--timeout SECONDS]

Exit codes: 0 = every item scanned (a BLOCK verdict is data, not
an error), 2 = one or more scans errored, 3 = usage error.
"""

import argparse
import json
import os
import platform
import re
import secrets
import subprocess
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_ROOT = os.path.dirname(HERE)
GATE_RUNNER = os.path.join(HERE, "gate_runner.py")
DEFAULT_AUDITOR = os.path.normpath(
    os.path.join(HERE, "..", "..", "skill-auditor", "scripts", "audit.py"))
DEFAULT_KNOWN_NAMES = os.path.join(SKILL_ROOT, "references", "known-names.txt")

sys.path.insert(0, HERE)
from severity import normalize  # noqa: E402

DISCLAIMER = ("A clean scan is not proof of safety: a rule pack can "
              "only catch what it knows, and runtime-fetch payloads "
              "beat static scans. See METHODS.md.")


def scanner_version():
    """Scanner version from skill.yaml, or "unknown" if unreadable."""
    path = os.path.join(SKILL_ROOT, "skill.yaml")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return "unknown"
    match = re.search(r'^version:\s*["\']?([^"\'\s]+)', text, re.M)
    return match.group(1) if match else "unknown"


def build_manifest(auditor, run_id, scanned_at):
    """Batch run manifest: one id for the whole batch."""
    return {
        "scanner": "skill-security-scanner",
        "scanner_version": scanner_version(),
        "scanned_at": scanned_at,
        "run_id": run_id,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "auditor": auditor,
    }


def load_manifest(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        return None, "cannot read corpus manifest: %s" % exc
    if not isinstance(data, dict):
        return None, "corpus manifest is not a JSON object"
    return data, None


def scan_one(skill_dir, auditor, known_names, timeout, run_id):
    """Run one single scan; return (report, error)."""
    cmd = [sys.executable, GATE_RUNNER, "scan", skill_dir, "--json",
           "--run-id", run_id, "--timeout", str(timeout)]
    if auditor:
        cmd += ["--auditor", auditor]
    if known_names:
        cmd += ["--known-names", known_names]
    provenance = os.path.join(skill_dir, "provenance.json")
    if os.path.isfile(provenance):
        cmd += ["--provenance", provenance]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True,
                              errors="replace", timeout=900)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "scan engine error: %s" % exc
    try:
        return json.loads(proc.stdout), None
    except ValueError:
        return None, "gate runner returned non-JSON output: %s" % proc.stderr[:200]


def build_row(report, source, batch_manifest):
    """One dataset row from one gate runner report."""
    findings = []
    by_gate = {}
    by_native = {}
    by_level = {}
    gate_status = {}
    for gate in report.get("gates", []):
        key = str(gate.get("gate"))
        gate_status[key] = gate.get("status")
        for finding in gate.get("findings", []):
            native = finding.get("severity", "?")
            level = normalize(gate.get("gate"), native)
            findings.append({
                "gate": gate.get("gate"),
                "check": finding.get("check", "?"),
                "severity": native,
                "severity_level": level,
                "file": finding.get("file", ""),
                "line": finding.get("line", 0),
                "evidence": finding.get("evidence", ""),
                "explanation": finding.get("explanation", ""),
            })
            by_gate[key] = by_gate.get(key, 0) + 1
            by_native[native] = by_native.get(native, 0) + 1
            by_level[level] = by_level.get(level, 0) + 1
    return {
        "skill": report.get("skill"),
        "path": report.get("path"),
        "folder_hash": report.get("folder_hash"),
        "verdict": report.get("verdict"),
        "source": source,
        "manifest": report.get("manifest") or batch_manifest,
        "gate_status": gate_status,
        "finding_counts": {
            "total": len(findings),
            "by_gate": by_gate,
            "by_severity_native": by_native,
            "by_severity_normalized": by_level,
        },
        "findings": findings,
        "scan_error": None,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Scan a corpus of skills into a research dataset.")
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", default="")
    ap.add_argument("--manifest", default="")
    ap.add_argument("--auditor", default=DEFAULT_AUDITOR)
    ap.add_argument("--known-names", default=DEFAULT_KNOWN_NAMES)
    ap.add_argument("--timeout", type=int, default=120)
    args = ap.parse_args(argv)

    if not os.path.isdir(args.corpus):
        print("error: not a directory: %s" % args.corpus, file=sys.stderr)
        return 3
    corpus_manifest = {}
    if args.manifest:
        corpus_manifest, err = load_manifest(args.manifest)
        if err:
            print("error: %s" % err, file=sys.stderr)
            return 3
    manifest_items = corpus_manifest.get("items", {})
    if not isinstance(manifest_items, dict):
        manifest_items = {}

    started_at = datetime.now(timezone.utc).isoformat()
    run_id = secrets.token_hex(8)
    auditor = args.auditor if os.path.isfile(args.auditor) else ""
    known = args.known_names if os.path.isfile(args.known_names) else ""
    batch_manifest = build_manifest(args.auditor, run_id, started_at)

    names = sorted(os.listdir(args.corpus))
    rows = []
    skipped = []
    errors = 0
    for name in names:
        if name.startswith("."):
            continue
        skill_dir = os.path.join(args.corpus, name)
        if not os.path.isdir(skill_dir):
            continue
        if not os.path.isfile(os.path.join(skill_dir, "SKILL.md")):
            skipped.append({"directory": name, "reason": "no SKILL.md"})
            continue
        report, err = scan_one(skill_dir, auditor, known,
                               args.timeout, run_id)
        if report is None:
            errors += 1
            rows.append({
                "skill": name, "path": skill_dir, "folder_hash": None,
                "verdict": None, "source": manifest_items.get(name),
                "manifest": batch_manifest, "gate_status": {},
                "finding_counts": {"total": 0, "by_gate": {},
                                   "by_severity_native": {},
                                   "by_severity_normalized": {}},
                "findings": [], "scan_error": err,
            })
            continue
        source = manifest_items.get(name)
        rows.append(build_row(report, source, batch_manifest))

    verdict_counts = {}
    gate_status_counts = {}
    native_counts = {}
    level_counts = {}
    total_findings = 0
    for row in rows:
        if row["verdict"]:
            verdict_counts[row["verdict"]] = verdict_counts.get(row["verdict"], 0) + 1
        for gate, status in row["gate_status"].items():
            gate_status_counts.setdefault(gate, {})
            gate_status_counts[gate][status] = gate_status_counts[gate].get(status, 0) + 1
        counts = row["finding_counts"]
        total_findings += counts["total"]
        for key, value in counts["by_severity_native"].items():
            native_counts[key] = native_counts.get(key, 0) + value
        for key, value in counts["by_severity_normalized"].items():
            level_counts[key] = level_counts.get(key, 0) + value

    summary = {
        "corpus": {
            "directory": os.path.abspath(args.corpus),
            "items": len(rows) + len(skipped),
            "scanned": len(rows),
            "skipped": skipped,
            "manifest_supplied": bool(args.manifest),
            "source": corpus_manifest.get("source"),
            "inclusion_criteria": corpus_manifest.get("inclusion_criteria"),
            "collected_at": corpus_manifest.get("collected_at"),
        },
        "manifest": batch_manifest,
        "disclaimer": DISCLAIMER,
        "verdict_counts": verdict_counts,
        "gate_status_counts": gate_status_counts,
        "severity_counts": {"normalized": level_counts, "native": native_counts},
        "total_findings": total_findings,
        "scan_errors": errors,
        "rows": len(rows),
    }

    summary_path = args.summary or (args.out + ".summary.json")
    try:
        with open(args.out, "w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, ensure_ascii=True) + "\n")
        with open(summary_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(summary, indent=2, ensure_ascii=True) + "\n")
    except OSError as exc:
        print("error: cannot write output: %s" % exc, file=sys.stderr)
        return 3
    print("scanned %d skills, %d skipped, %d errors; rows in %s; summary in %s"
          % (len(rows), len(skipped), errors, args.out, summary_path))
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
