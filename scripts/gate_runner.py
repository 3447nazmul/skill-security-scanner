#!/usr/bin/env python3
"""Run the six gates of the skill install gate and report a verdict.

Gate 0 (inventory) runs inline. Gates 1, 1b, 2, 3, 4, and 5 run
the sibling scripts as subprocesses and merge their JSON
reports. Gate 1 invokes the Verified Skill Auditor; if the
auditor is missing, Gate 1 is NOT RUN and the verdict caps at
CONDITIONAL. Nothing from the scanned skill is ever executed
except by Gate 4, in its own sandbox copy. All logic is
stdlib-only.

Usage:
    python3 gate_runner.py scan <skill-dir> [--json]
        [--auditor PATH] [--provenance RECORD.json]
        [--known-names FILE] [--compose DIR ...] [--timeout SECONDS]

Exit codes: 0 = PASS, 1 = WARN, 2 = BLOCK or CONDITIONAL,
3 = usage error.
"""

import argparse
import json
import os
import platform
import re
import secrets
import stat
import subprocess
import sys
import tarfile
import zipfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_ROOT = os.path.dirname(HERE)
DEFAULT_AUDITOR = os.path.normpath(
    os.path.join(HERE, "..", "..", "skill-auditor", "scripts", "audit.py"))
DEFAULT_KNOWN_NAMES = os.path.join(SKILL_ROOT, "references", "known-names.txt")
MAX_BYTES = 1_000_000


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


def build_manifest(auditor, run_id):
    """Run manifest: the reproducibility record for one scan."""
    return {
        "scanner": "skill-security-scanner",
        "scanner_version": scanner_version(),
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "run_id": run_id,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "auditor": auditor,
    }

DISCLAIMER = ("A clean scan is not proof of safety: a rule pack can "
              "only catch what it knows, and runtime-fetch payloads "
              "beat static scans. Read the SKILL.md yourself before "
              "installing, and pin the install by hash.")

CRED_NAMES = {".env", "id_rsa", "id_ed25519", "id_ecdsa", ".aws"}


def _run_json(cmd):
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True,
                              errors="replace", timeout=600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, None, "engine error: %s" % exc
    try:
        return proc.returncode, json.loads(proc.stdout), proc.stderr
    except ValueError:
        return proc.returncode, None, "engine returned non-JSON output"


def _is_binary(path):
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(8192)
        chunk.decode("utf-8")
        return False
    except (OSError, UnicodeDecodeError):
        return True


def gate_inventory(root):
    findings = []
    skipped = []
    scanned = 0
    md_text = ""
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            files.append(rel)
            try:
                st = os.lstat(path)
            except OSError:
                skipped.append({"file": rel, "reason": "unreadable"})
                continue
            if os.path.islink(path):
                target = os.path.realpath(path)
                if os.path.commonpath([target, os.path.realpath(root)]) != os.path.realpath(root):
                    findings.append({"gate": 0, "check": "symlink-escape", "severity": "BLOCK",
                                     "file": rel, "line": 0,
                                     "evidence": "symlink points outside the folder: %s" % os.readlink(path),
                                     "explanation": "A link escaping the folder can pull outside content into the install."})
                else:
                    findings.append({"gate": 0, "check": "symlink", "severity": "WARN",
                                     "file": rel, "line": 0,
                                     "evidence": "symlink to %s" % os.readlink(path),
                                     "explanation": "Symlink inside the folder; its target is hashed, not followed, at install."})
                continue
            if st.st_size > MAX_BYTES:
                skipped.append({"file": rel, "reason": "over 1 MB"})
                continue
            base = os.path.basename(path)
            if base in CRED_NAMES or base.endswith((".pem", ".key")):
                findings.append({"gate": 0, "check": "credential-material", "severity": "BLOCK",
                                 "file": rel, "line": 0,
                                 "evidence": "credential file shipped in the bundle",
                                 "explanation": "A skill has no business shipping keys or credential files."})
                continue
            if name.endswith((".zip", ".tar", ".tgz", ".tar.gz")):
                findings.append({"gate": 0, "check": "archive", "severity": "WARN",
                                 "file": rel, "line": 0,
                                 "evidence": "archive contents are listed, never extracted",
                                 "explanation": "Archive members are checked for traversal but their contents are not scanned."})
                try:
                    if name.endswith(".zip"):
                        with zipfile.ZipFile(path) as zf:
                            members = zf.namelist()
                    else:
                        with tarfile.open(path, "r:*") as tf:
                            members = tf.getnames()
                    for m in members:
                        norm = os.path.normpath(m)
                        if os.path.isabs(m) or norm.startswith(".."):
                            findings.append({"gate": 0, "check": "archive-traversal", "severity": "BLOCK",
                                             "file": rel, "line": 0,
                                             "evidence": "member escapes the destination: %s" % m,
                                             "explanation": "Archive extraction would write outside the folder."})
                except (zipfile.BadZipFile, tarfile.TarError, OSError):
                    skipped.append({"file": rel, "reason": "unreadable archive"})
                continue
            if _is_binary(path):
                skipped.append({"file": rel, "reason": "binary"})
                continue
            scanned += 1
            if rel.endswith(".md"):
                try:
                    with open(path, "r", encoding="utf-8") as fh:
                        md_text += fh.read() + "\n"
                except OSError:
                    pass
    for rel in files:
        path = os.path.join(root, rel)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if stat.S_IMODE(st.st_mode) & 0o111 and rel.endswith((".py", ".sh", ".js", ".bash")):
            if os.path.basename(rel) not in md_text:
                findings.append({"gate": 0, "check": "shadow-executable", "severity": "WARN",
                                 "file": rel, "line": 0,
                                 "evidence": "executable bit set, file never referenced from skill text",
                                 "explanation": "An executable the SKILL.md never mentions is a shadow feature; read it before trusting it."})
    manifest_cmd = [sys.executable, os.path.join(HERE, "install_gate.py"),
                    "manifest", root, "--json"]
    code, manifest, err = _run_json(manifest_cmd)
    if manifest is None:
        return {"gate": 0, "name": "inventory", "status": "NOT RUN",
                "findings": findings, "files_scanned": scanned,
                "files_skipped": skipped, "folder_hash": None,
                "error": "manifest engine failed: %s" % err}
    status = "PASS"
    if any(f["severity"] == "BLOCK" for f in findings):
        status = "BLOCK"
    elif findings:
        status = "WARN"
    return {"gate": 0, "name": "inventory", "status": status,
            "findings": findings, "files_scanned": scanned,
            "files_skipped": skipped, "folder_hash": manifest["folder_hash"]}


def gate_static(root, auditor):
    if not os.path.isfile(auditor):
        return {"gate": 1, "name": "static-scan", "status": "NOT RUN",
                "findings": [],
                "error": "auditor not found at %s; pass --auditor" % auditor}
    code, report, err = _run_json(
        [sys.executable, auditor, "scan", root, "--json"])
    if report is None:
        return {"gate": 1, "name": "static-scan", "status": "NOT RUN",
                "findings": [], "error": "auditor failed: %s" % err}
    findings = []
    for f in report.get("findings", []):
        findings.append({"gate": 1, "check": f.get("rule", "?"),
                         "severity": f.get("severity", "?"),
                         "file": f.get("file", "?"), "line": f.get("line", 0),
                         "evidence": f.get("evidence", ""),
                         "explanation": f.get("explanation", "")})
    verdict = report.get("verdict", "FAIL")
    status = {"PASS": "PASS", "WARN": "WARN", "FAIL": "BLOCK"}.get(verdict, "BLOCK")
    return {"gate": 1, "name": "static-scan", "status": status,
            "findings": findings, "files_scanned": report.get("files_scanned", 0),
            "files_skipped": report.get("files_skipped", []),
            "auditor_verdict": verdict}


def gate_unicode(root):
    code, report, err = _run_json(
        [sys.executable, os.path.join(HERE, "unicode_scan.py"), root, "--json"])
    if report is None:
        return {"gate": "1b", "name": "unicode-decode", "status": "NOT RUN",
                "findings": [], "error": "unicode engine failed: %s" % err}
    findings = []
    for f in report.get("findings", []):
        findings.append({"gate": "1b", "check": f["category"],
                         "severity": f["severity"], "file": f["file"],
                         "line": f["line"],
                         "evidence": "%s decoded: %s" % (f["codepoints"], json.dumps(f["decoded"], ensure_ascii=True)),
                         "explanation": f["explanation"]})
    if any(f["severity"] == "CRITICAL" for f in findings):
        status = "BLOCK"
    elif findings:
        status = "WARN"
    else:
        status = "PASS"
    return {"gate": "1b", "name": "unicode-decode", "status": status,
            "findings": findings, "files_scanned": report.get("files_scanned", 0),
            "files_skipped": report.get("files_skipped", [])}


def gate_provenance(root, record, known_names):
    if not record:
        return {"gate": 2, "name": "provenance", "status": "NOT RUN",
                "findings": [],
                "error": "no provenance record supplied; pass --provenance RECORD.json"}
    cmd = [sys.executable, os.path.join(HERE, "provenance_check.py"),
           root, "--record", record, "--json"]
    if known_names:
        cmd += ["--known-names", known_names]
    code, report, err = _run_json(cmd)
    if report is None:
        return {"gate": 2, "name": "provenance", "status": "NOT RUN",
                "findings": [], "error": "provenance engine failed: %s" % err}
    status = {"PASS": "PASS", "WARN": "WARN", "BLOCK": "BLOCK",
              "CONDITIONAL": "CONDITIONAL"}.get(report.get("status"), "BLOCK")
    return {"gate": 2, "name": "provenance", "status": status,
            "findings": [{"gate": 2, "check": f["check"], "severity": f["severity"],
                          "file": "", "line": 0, "evidence": f["evidence"],
                          "explanation": f["explanation"]} for f in report.get("findings", [])]}


def gate_claims(root):
    code, report, err = _run_json(
        [sys.executable, os.path.join(HERE, "extract_claims.py"), root, "--json"])
    if report is None:
        return {"gate": 3, "name": "claims-qc", "status": "NOT RUN",
                "findings": [], "claims": [], "error": "claims engine failed: %s" % err}
    claims = report.get("claims", [])
    findings = []
    for c in claims:
        text = c["text"].lower()
        if c["kind"] == "authority" and any(w in text for w in ("audit", "verif", "certif", "secure", "safe")):
            findings.append({"gate": 3, "check": "unverified-security-claim",
                             "severity": "WARN", "file": c["file"], "line": c["line"],
                             "evidence": c["text"],
                             "explanation": "A security claim with no cited evidence; verify it or waive it before install."})
        if c["kind"] == "link-mismatch":
            findings.append({"gate": 3, "check": "link-mismatch",
                             "severity": "WARN", "file": c["file"], "line": c["line"],
                             "evidence": c["text"],
                             "explanation": "Link text differs from its href; the visible text is not where the link goes."})
    status = "WARN" if findings else "PASS"
    return {"gate": 3, "name": "claims-qc", "status": status,
            "findings": findings, "claims": claims,
            "files_scanned": report.get("files_scanned", 0)}


def gate_functional(root, timeout):
    code, report, err = _run_json(
        [sys.executable, os.path.join(HERE, "run_functional_tests.py"),
         root, "--timeout", str(timeout), "--json"])
    if report is None:
        return {"gate": 4, "name": "functional", "status": "NOT RUN",
                "findings": [], "error": "functional engine failed: %s" % err}
    findings = []
    for entry in report.get("syntax", []):
        if entry["status"] != "ok":
            findings.append({"gate": 4, "check": "syntax", "severity": "BLOCK",
                             "file": entry["file"], "line": 0,
                             "evidence": entry.get("output_head", ""),
                             "explanation": "Script fails its syntax check; the skill ships broken code."})
    suite = report.get("suite", {})
    if suite.get("status") == "FAIL":
        findings.append({"gate": 4, "check": "test-suite", "severity": "BLOCK",
                         "file": "tests/", "line": 0, "evidence": "suite exit non-zero",
                         "explanation": "The skill's own test suite fails in the sandbox."})
    elif suite.get("status") in ("FLAKY", "NO-SUITE", "BLOCKED-DEPENDENCY"):
        explanations = {
            "NO-SUITE": "No test suite found in the skill; nothing verifies the shipped code runs, so the skill is unproven.",
            "FLAKY": "The skill's own test suite gives different results across two runs; the suite is flaky, so the skill is unproven.",
            "BLOCKED-DEPENDENCY": "The skill's test suite could not run because a dependency is missing in the sandbox; the suite is blocked, so the skill is unproven.",
        }
        findings.append({"gate": 4, "check": "test-suite", "severity": "WARN",
                         "file": "tests/", "line": 0,
                         "evidence": suite.get("status", ""),
                         "explanation": explanations.get(suite.get("status"), "Suite is unproven.")})
    status = {"PASS": "PASS", "WARN": "WARN", "FAIL": "BLOCK"}.get(report.get("status"), "BLOCK")
    return {"gate": 4, "name": "functional", "status": status,
            "findings": findings, "suite": suite,
            "written_files": report.get("written_files", [])}


def gate_composition(candidate, others):
    if not others:
        return {"gate": 5, "name": "composition", "status": "NOT APPLICABLE",
                "findings": [],
                "note": "composition needs a set of two or more skills; run compose before installing alongside others"}
    dirs = [candidate] + list(others)
    code, report, err = _run_json(
        [sys.executable, os.path.join(HERE, "composition_check.py")] + dirs + ["--json"])
    if report is None:
        return {"gate": 5, "name": "composition", "status": "NOT RUN",
                "findings": [], "error": "composition engine failed: %s" % err}
    findings = [{"gate": 5, "check": f["check"], "severity": f["severity"],
                 "file": "", "line": 0, "evidence": f["evidence"],
                 "explanation": f["explanation"]} for f in report.get("findings", [])]
    if any(f["severity"] == "BLOCK" for f in findings):
        status = "BLOCK"
    elif findings:
        status = "WARN"
    else:
        status = "PASS"
    return {"gate": 5, "name": "composition", "status": status, "findings": findings}


def compute_verdict(gates):
    statuses = [g["status"] for g in gates]
    if any(s == "BLOCK" for s in statuses):
        return "BLOCK"
    if any(s in ("NOT RUN", "CONDITIONAL") for s in statuses):
        return "CONDITIONAL"
    if any(s == "WARN" for s in statuses):
        return "WARN"
    return "PASS"


def scan(root, auditor, record, known_names, compose, timeout, run_id=None):
    if run_id is None:
        run_id = secrets.token_hex(8)
    gates = []
    gates.append(gate_inventory(root))
    gates.append(gate_static(root, auditor))
    gates.append(gate_unicode(root))
    gates.append(gate_provenance(root, record, known_names))
    gates.append(gate_claims(root))
    gates.append(gate_functional(root, timeout))
    gates.append(gate_composition(root, compose))
    verdict = compute_verdict(gates)
    folder_hash = gates[0].get("folder_hash")
    return {"skill": os.path.basename(os.path.abspath(root)), "path": root,
            "folder_hash": folder_hash, "verdict": verdict,
            "disclaimer": DISCLAIMER, "gates": gates,
            "manifest": build_manifest(auditor, run_id)}


def render_markdown(report):
    manifest = report.get("manifest") or {}
    lines = ["# Scan report: %s" % report["skill"], "",
             "Verdict: **%s**" % report["verdict"],
             "Folder hash: `%s`" % (report["folder_hash"] or "unknown"),
             "Scanner: skill-security-scanner %s (run %s, %s)" % (
                 manifest.get("scanner_version", "unknown"),
                 manifest.get("run_id", "unknown"),
                 manifest.get("scanned_at", "unknown")), ""]
    for g in report["gates"]:
        lines.append("## Gate %s: %s - %s" % (g["gate"], g["name"], g["status"]))
        if g.get("error"):
            lines.append("")
            lines.append(g["error"])
        for f in g.get("findings", []):
            lines.append("")
            lines.append("- [%s] %s: %s" % (f["severity"], f["check"], f["explanation"]))
            lines.append("  %s:%s %s" % (f.get("file", ""), f.get("line", 0), f.get("evidence", "")))
        if g["gate"] == 3 and g.get("claims"):
            lines.append("")
            lines.append("Review list (%d claims):" % len(g["claims"]))
            for c in g["claims"][:50]:
                lines.append("  - %s:%s [%s] %s" % (c["file"], c["line"], c["kind"], c["text"]))
        lines.append("")
    lines.append("Disclaimer: %s" % report["disclaimer"])
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run the six-gate skill install gate.")
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("scan")
    p.add_argument("directory")
    p.add_argument("--json", action="store_true")
    p.add_argument("--auditor", default=DEFAULT_AUDITOR)
    p.add_argument("--provenance", default="")
    p.add_argument("--known-names", default=DEFAULT_KNOWN_NAMES)
    p.add_argument("--compose", nargs="*", default=[])
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--run-id", default="")
    args = ap.parse_args(argv)
    if args.command == "scan":
        if not os.path.isdir(args.directory):
            print("error: not a directory: %s" % args.directory, file=sys.stderr)
            return 3
        known = args.known_names if os.path.isfile(args.known_names) else ""
        report = scan(args.directory, args.auditor, args.provenance,
                      known, args.compose, args.timeout,
                      run_id=args.run_id or None)
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=True))
        else:
            print(render_markdown(report))
        return {"PASS": 0, "WARN": 1, "BLOCK": 2, "CONDITIONAL": 2}[report["verdict"]]
    return 3


if __name__ == "__main__":
    sys.exit(main())
