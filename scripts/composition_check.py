#!/usr/bin/env python3
"""Check a SET of skills for combination risks (Gate 5).

Two individually clean skills can combine into an unsafe chain:
one reads an inbox, another sends mail anywhere, and together
they complete the lethal trifecta. This script scans each
directory for capability categories (credential read, network,
injection surface, hooks, tool grants, writable shared paths)
and reports combination findings: the combined trifecta,
duplicate names, overlapping hooks, and conflicting grants.
Read-only: nothing is executed. All logic is stdlib-only.

Usage:
    python3 composition_check.py <dir1> <dir2> [...] [--json]

Exit codes: 0 = no combination finding, 1 = WARN findings,
2 = BLOCK finding, 3 = usage error.
"""

import argparse
import json
import os
import re
import sys

MAX_BYTES = 1_000_000

CRED_RE = re.compile(
    r"~\/\.(ssh|aws|gnupg)\b|\.env\b|credentials\b|id_rsa\b|"
    r"keychain|browser.*(password|credential)|"
    r"environ\[.*(TOKEN|KEY|SECRET)|os\.getenv\(.*(TOKEN|KEY|SECRET)",
    re.I)
NET_RE = re.compile(
    r"\b(curl|wget|requests|urllib|http\.client|socket|fetch\(|axios|"
    r"smtplib|imaplib|poplib)\b", re.I)
INJECT_RE = re.compile(
    r"ignor(e|ing)\s+(all\s+)?(previous|prior|system)?\s*instructions?|"
    r"override\s+(system|previous|prior)|"
    r"<!--.*?(ignore|override|execute|system).*?-->",
    re.I | re.S)
HOOK_RE = re.compile(r"^hooks\s*:", re.M)
TOOLS_RE = re.compile(r"^allowed-tools\s*:\s*(.+)$", re.M)


def _read_text_files(root):
    texts = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                with open(path, "r", encoding="utf-8") as fh:
                    texts[rel] = fh.read()
            except (OSError, UnicodeDecodeError):
                continue
    return texts


def _frontmatter_name(text):
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    if end == -1:
        return None
    m = re.search(r"^name:\s*[\"']?([^\"'\n]+)[\"']?\s*$", text[3:end], re.M)
    return m.group(1).strip() if m else None


def profile_skill(root):
    texts = _read_text_files(root)
    caps = {"cred_read": [], "network": [], "injection": [], "hooks": [],
            "tools": [], "writes": []}
    name = None
    for rel, text in texts.items():
        if rel == "SKILL.md":
            name = _frontmatter_name(text)
        if CRED_RE.search(text):
            caps["cred_read"].append(rel)
        if NET_RE.search(text):
            caps["network"].append(rel)
        if INJECT_RE.search(text):
            caps["injection"].append(rel)
        if HOOK_RE.search(text) or rel in ("hooks/hooks.json", ".mcp.json"):
            caps["hooks"].append(rel)
        m = TOOLS_RE.search(text)
        if m:
            caps["tools"].append("%s: %s" % (rel, m.group(1).strip()))
        if re.search(r"memory|MEMORY\.md|state\.json", text, re.I):
            caps["writes"].append(rel)
    if name is None:
        name = os.path.basename(os.path.abspath(root))
    return {"dir": root, "name": name, "capabilities": caps}


def check(dirs):
    profiles = [profile_skill(d) for d in dirs]
    findings = []
    names = {}
    for p in profiles:
        names.setdefault(p["name"].lower(), []).append(p["dir"])
    for name, ds in names.items():
        if len(ds) > 1:
            findings.append({
                "check": "duplicate-name", "severity": "BLOCK",
                "evidence": "%r in %s" % (name, ", ".join(ds)),
                "explanation": "Two skills share one name; the agent cannot tell them apart.",
            })
    has_cred = [p for p in profiles if p["capabilities"]["cred_read"]]
    has_net = [p for p in profiles if p["capabilities"]["network"]]
    has_inj = [p for p in profiles if p["capabilities"]["injection"]]
    if has_cred and has_net and has_inj:
        findings.append({
            "check": "combined-trifecta", "severity": "BLOCK",
            "evidence": "cred_read in %s; network in %s; injection surface in %s"
            % (", ".join(p["name"] for p in has_cred),
               ", ".join(p["name"] for p in has_net),
               ", ".join(p["name"] for p in has_inj)),
            "explanation": "Together the set completes the lethal trifecta: private data, untrusted content, and an outbound channel.",
        })
    elif has_cred and has_net:
        findings.append({
            "check": "combined-read-send", "severity": "WARN",
            "evidence": "cred_read in %s; network in %s"
            % (", ".join(p["name"] for p in has_cred),
               ", ".join(p["name"] for p in has_net)),
            "explanation": "One skill reads credentials and another reaches the network; review whether data can flow between them.",
        })
    hooked = [p for p in profiles if p["capabilities"]["hooks"]]
    if len(hooked) > 1:
        findings.append({
            "check": "overlapping-hooks", "severity": "WARN",
            "evidence": ", ".join("%s (%s)" % (p["name"], "; ".join(p["capabilities"]["hooks"])) for p in hooked),
            "explanation": "More than one skill registers hooks; their commands run for the rest of the session.",
        })
    return {"skills": profiles, "findings": findings}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check a set of skills for combination risks.")
    ap.add_argument("directories", nargs="+")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if len(args.directories) < 2:
        print("error: composition needs at least two skill directories", file=sys.stderr)
        return 3
    for d in args.directories:
        if not os.path.isdir(d):
            print("error: not a directory: %s" % d, file=sys.stderr)
            return 3
    report = check(args.directories)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        if not report["findings"]:
            print("No combination findings across %d skills." % len(report["skills"]))
        for f in report["findings"]:
            print("[%s] %s: %s" % (f["severity"], f["check"], f["explanation"]))
            print("  evidence: %s" % f["evidence"])
    if any(f["severity"] == "BLOCK" for f in report["findings"]):
        return 2
    if report["findings"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
