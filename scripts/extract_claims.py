#!/usr/bin/env python3
"""Extract numbers, claims, and links from skill text into a review list.

Gate 3 of the skill-security-scanner. This script never judges
truth and never fetches a URL: it produces the list a human
operator verifies against sources. Fenced code blocks are
skipped, so example code is not mistaken for claims. All logic
is stdlib-only.

Usage:
    python3 extract_claims.py <skill-dir> [--json]

Exit codes: 0 = list produced, 2 = usage error. A long list is
not a bad verdict; it is a long review.
"""

import argparse
import csv
import json
import os
import re
import sys

MAX_BYTES = 1_000_000
TEXT_EXTS = {".md", ".yaml", ".yml", ".txt", ".rst"}

NUMBER_RE = re.compile(
    r"\b\d[\d,]*(?:\.\d+)?\s*(?:%|percent|stars?|downloads?|users?|installs?|skills?|ms|s\b|seconds?|minutes?|hours?|days?|x\b|times\b)?",
    re.I)
AUTHORITY_RE = re.compile(
    r"\b(official|verified|audited|certified|recommended|trusted|guaranteed|proven|secure|safe|enterprise-grade|battle-tested)\b",
    re.I)
URL_RE = re.compile(r"https?://[^\s)>\]\"']+")
VERSION_RE = re.compile(r"\bv?\d+\.\d+(?:\.\d+)?\b")
LINK_RE = re.compile(r"\[([^\]]*)\]\((https?://[^)\s]+)\)")


def _strip_code_blocks(lines):
    out = []
    in_fence = False
    for line in lines:
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return out


def extract_file(relpath, text):
    rows = []
    lines = _strip_code_blocks(text.splitlines())
    for lineno, line in enumerate(lines, 1):
        for m in LINK_RE.finditer(line):
            visible, href = m.group(1), m.group(2)
            kind = "link-mismatch" if visible and visible not in href and not href.startswith("https://github.com/") else "url"
            if visible and href and visible.strip() not in href:
                kind = "link-mismatch"
            rows.append({"file": relpath, "line": lineno, "kind": kind,
                         "text": "visible %r href %s" % (visible, href)})
        for m in URL_RE.finditer(line):
            if any(r["file"] == relpath and r["line"] == lineno and m.group(0) in r["text"] for r in rows):
                continue
            rows.append({"file": relpath, "line": lineno, "kind": "url", "text": m.group(0)})
        for m in NUMBER_RE.finditer(line):
            token = m.group(0).strip()
            if re.fullmatch(r"\d+", token):
                continue
            rows.append({"file": relpath, "line": lineno, "kind": "number", "text": token})
        for m in AUTHORITY_RE.finditer(line):
            rows.append({"file": relpath, "line": lineno, "kind": "authority", "text": m.group(0)})
        for m in VERSION_RE.finditer(line):
            rows.append({"file": relpath, "line": lineno, "kind": "version", "text": m.group(0)})
    return rows


def extract_dir(root):
    rows = []
    scanned = 0
    skipped = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if os.path.splitext(name)[1].lower() not in TEXT_EXTS:
                continue
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    skipped.append({"file": rel, "reason": "over 1 MB"})
                    continue
                with open(path, "r", encoding="utf-8") as fh:
                    text = fh.read()
            except (OSError, UnicodeDecodeError):
                skipped.append({"file": rel, "reason": "unreadable"})
                continue
            scanned += 1
            rows.extend(extract_file(rel, text))
    return {"files_scanned": scanned, "files_skipped": skipped, "claims": rows}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Extract claims and links from skill text.")
    ap.add_argument("directory")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.directory):
        print("error: not a directory: %s" % args.directory, file=sys.stderr)
        return 2
    report = extract_dir(args.directory)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        writer = csv.writer(sys.stdout)
        writer.writerow(["file", "line", "kind", "text"])
        for row in report["claims"]:
            writer.writerow([row["file"], row["line"], row["kind"], row["text"]])
    return 0


if __name__ == "__main__":
    sys.exit(main())
