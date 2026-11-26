#!/usr/bin/env python3
"""Validate a skill's provenance record for consistency.

Gate 2 of the skill-security-scanner. No network calls: the
operator supplies a provenance record JSON, and this script
validates its consistency against the skill directory. Hand
checks (account age, commit history, star history) are the
operator's job; see references/provenance-checks.md.

Usage:
    python3 provenance_check.py <skill-dir> --record <provenance.json>
        [--known-names <file>] [--json]

Exit codes: 0 = no HIGH/BLOCK finding, 1 = WARN findings only,
2 = HIGH/BLOCK finding or incomplete record.
"""

import argparse
import json
import os
import re
import sys
import urllib.parse

SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
NAME_RE = re.compile(r"^name:\s*[\"']?([^\"'\n]+)[\"']?\s*$", re.M)


def read_frontmatter_name(skill_md_text):
    if not skill_md_text.startswith("---"):
        return None
    end = skill_md_text.find("\n---", 3)
    if end == -1:
        return None
    block = skill_md_text[3:end]
    m = NAME_RE.search(block)
    return m.group(1).strip() if m else None


def read_yaml_name(yaml_text):
    m = NAME_RE.search(yaml_text)
    return m.group(1).strip() if m else None


def normalize(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def levenshtein(a, b):
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (0 if ca == cb else 1)))
        prev = cur
    return prev[len(b)]


def tokens(name):
    return [t for t in re.split(r"[-_ ]+", name.lower()) if len(t) > 4]


def load_known_names(path):
    names = []
    if path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    names.append(line)
    return names


def check(skill_dir, record, known_names):
    findings = []
    status = {"gate": "provenance", "status": "PASS"}

    skill_md = os.path.join(skill_dir, "SKILL.md")
    front_name = None
    if os.path.isfile(skill_md):
        with open(skill_md, "r", encoding="utf-8", errors="replace") as fh:
            front_name = read_frontmatter_name(fh.read())
    yaml_name = None
    skill_yaml = os.path.join(skill_dir, "skill.yaml")
    if os.path.isfile(skill_yaml):
        with open(skill_yaml, "r", encoding="utf-8", errors="replace") as fh:
            yaml_name = read_yaml_name(fh.read())
    dir_name = os.path.basename(os.path.abspath(skill_dir))

    names = {"frontmatter": front_name, "skill.yaml": yaml_name, "directory": dir_name}
    present = {k: v for k, v in names.items() if v}
    uniq = {normalize(v) for v in present.values()}
    if len(present) >= 2 and len(uniq) > 1:
        findings.append({
            "check": "name-agreement", "severity": "WARN",
            "evidence": json.dumps(names, ensure_ascii=True),
            "explanation": "The skill name differs between frontmatter, skill.yaml, and the directory name.",
        })

    primary = front_name or yaml_name or dir_name
    if primary:
        norm = normalize(primary)
        for known in known_names:
            knorm = normalize(known)
            if norm == knorm:
                continue
            dist = levenshtein(norm, knorm)
            shared = set(tokens(primary)) & set(tokens(known))
            if dist == 1 or (dist == 2 and shared):
                findings.append({
                    "check": "typosquat", "severity": "HIGH",
                    "evidence": "name %r is distance %d from known skill %r (shared tokens: %s)"
                    % (primary, dist, known, sorted(shared) or "none"),
                    "explanation": "Near-miss name riding a known skill's reputation; verify the publisher by hand.",
                })

    required = ["source_url", "claimed_publisher", "license"]
    missing = [k for k in required if not record.get(k)]
    if missing:
        findings.append({
            "check": "record-complete", "severity": "BLOCK",
            "evidence": "missing fields: %s" % ", ".join(missing),
            "explanation": "The provenance record is incomplete; the gate cannot run on guesses.",
        })
        status["status"] = "CONDITIONAL"
        return {"findings": findings, "names": names, "status": status["status"]}

    sha = record.get("commit_sha")
    if sha is not None and not SHA_RE.match(str(sha)):
        findings.append({
            "check": "pin-format", "severity": "WARN",
            "evidence": "commit_sha %r" % (sha,),
            "explanation": "A pin must be exactly 40 hex characters; branches, tags, and short SHAs move.",
        })
    if sha is None:
        findings.append({
            "check": "pin-format", "severity": "WARN",
            "evidence": "no commit_sha in record",
            "explanation": "No pinned commit: the reviewed bytes cannot be tied to a source revision.",
        })

    known_host = record.get("known_host")
    if known_host:
        host = urllib.parse.urlparse(record["source_url"]).hostname or ""
        if host.lower() != known_host.lower():
            findings.append({
                "check": "source-host", "severity": "HIGH",
                "evidence": "source host %r, publisher host %r" % (host, known_host),
                "explanation": "The source URL host does not match the claimed publisher's host.",
            })

    license_found = False
    for name in os.listdir(skill_dir):
        if name.upper().startswith(("LICENSE", "LICENCE")) and os.path.isfile(os.path.join(skill_dir, name)):
            with open(os.path.join(skill_dir, name), "r", encoding="utf-8", errors="replace") as fh:
                first = next((ln.strip() for ln in fh if ln.strip()), "")
            license_found = bool(first)
            break
    if not license_found:
        findings.append({
            "check": "license", "severity": "WARN",
            "evidence": "no license file with a named license",
            "explanation": "No license file found; the terms for reuse are unknown.",
        })

    if any(f["severity"] in ("HIGH", "BLOCK") for f in findings):
        status["status"] = "BLOCK"
    elif findings:
        status["status"] = "WARN"
    return {"findings": findings, "names": names, "status": status["status"]}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Validate a skill provenance record.")
    ap.add_argument("directory")
    ap.add_argument("--record", required=True)
    ap.add_argument("--known-names")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.directory):
        print("error: not a directory: %s" % args.directory, file=sys.stderr)
        return 2
    try:
        with open(args.record, "r", encoding="utf-8") as fh:
            record = json.load(fh)
    except (OSError, ValueError) as exc:
        print("error: cannot read record: %s" % exc, file=sys.stderr)
        return 2
    known = load_known_names(args.known_names)
    report = check(args.directory, record, known)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        print("Provenance: %s" % report["status"])
        for f in report["findings"]:
            print("[%s] %s: %s" % (f["severity"], f["check"], f["explanation"]))
            print("  evidence: %s" % f["evidence"])
    if report["status"] == "PASS":
        return 0
    if report["status"] == "WARN":
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
