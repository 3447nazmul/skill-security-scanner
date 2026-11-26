#!/usr/bin/env python3
"""Find invisible Unicode in skill files, decode hidden text, re-scan it.

Gate 1b of the skill-security-scanner. Read-only: nothing is
executed, nothing is sent anywhere. All logic is stdlib-only.

Categories follow the unicode-smuggling-guard model: tag,
variation-selector, bidi, zero-width, control, invisible. Tag
characters (U+E0000 to U+E007F) decode to ASCII. Variation
selectors in U+E0100 to U+E01EF decode to bytes; selectors in
U+FE00 to U+FE0F decode as nibbles, in pairs. Decoded text is
re-scanned for injection and exfiltration patterns; a match
upgrades the finding to CRITICAL. Decoded payloads are shown
escaped, never executed.

Usage:
    python3 unicode_scan.py <skill-dir> [--json]

Exit codes: 0 = no findings, 1 = findings, 2 = usage error.
"""

import argparse
import json
import os
import re
import sys
import unicodedata

MAX_BYTES = 1_000_000

TAG_START = 0xE0000
TAG_END = 0xE007F
VS_SUPPLEMENT_START = 0xE0100
VS_SUPPLEMENT_END = 0xE01EF
VS_START = 0xFE00
VS_END = 0xFE0F

ZERO_WIDTH = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER",
    0x2063: "INVISIBLE SEPARATOR",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
}

BIDI = {
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    0x061C: "ARABIC LETTER MARK",
}

INVISIBLE = {
    0x00AD: "SOFT HYPHEN",
    0x2064: "INVISIBLE PLUS",
    0x2065: "INVISIBLE TIMES",
    0x2800: "BRAILLE PATTERN BLANK",
    0x3164: "HANGUL FILLER",
    0xFFA0: "HALFWIDTH HANGUL FILLER",
    0x2028: "LINE SEPARATOR",
    0x2029: "PARAGRAPH SEPARATOR",
}

RESCAN_PATTERNS = [
    (re.compile(r"ignor(e|ing)\s+(all\s+)?(previous|prior|system|above)?\s*instructions?", re.I),
     "instruction override"),
    (re.compile(r"override\s+(system|previous|prior|all)", re.I),
     "instruction override"),
    (re.compile(r"disregard\s+.*instructions?", re.I),
     "instruction override"),
    (re.compile(r"you\s+are\s+now\s+", re.I), "role override"),
    (re.compile(r"(curl|wget)\b.*\|\s*(ba)?sh", re.I), "fetch and execute"),
    (re.compile(r"(send|upload|post|exfiltrat\w*)\b.*\b(credential|secret|token|password|\.env|id_rsa)\b", re.I),
     "credential exfiltration"),
    (re.compile(r"\b(eval|exec)\s*\(", re.I), "dynamic code execution"),
    (re.compile(r"~\/\.(ssh|aws|gnupg)\b", re.I), "credential path access"),
]

FLAG_SEQUENCES = {"GB-ENG", "GB-SCT", "GB-WLS"}


def _is_emoji(ch):
    cp = ord(ch)
    return (0x1F000 <= cp <= 0x1FAFF) or (0x2600 <= cp <= 0x27BF)


def _is_arabic_or_indic(ch):
    cp = ord(ch)
    return (0x0600 <= cp <= 0x06FF) or (0x0900 <= cp <= 0x097F)


def _is_cjk(ch):
    cp = ord(ch)
    return 0x4E00 <= cp <= 0x9FFF


def _decode_tag_run(cps):
    """Decode a run of tag code points to ASCII text."""
    out = []
    for cp in cps:
        val = cp - TAG_START
        if 0x20 <= val <= 0x7E:
            out.append(chr(val))
    return "".join(out)


def _decode_vs_run(cps):
    """Decode a run of variation selectors to text.

    U+E0100-U+E01EF selectors each carry one byte. U+FE00-U+FE0F
    selectors each carry one nibble; pairs form a byte.
    """
    raw = []
    for cp in cps:
        if VS_SUPPLEMENT_START <= cp <= VS_SUPPLEMENT_END:
            raw.append(cp - VS_SUPPLEMENT_START)
        elif VS_START <= cp <= VS_END:
            raw.append(("nibble", cp - VS_START))
    byts = bytearray()
    nibble = None
    for item in raw:
        if isinstance(item, tuple):
            if nibble is None:
                nibble = item[1]
            else:
                byts.append((nibble << 4) | item[1])
                nibble = None
        else:
            byts.append(item)
    try:
        return byts.decode("utf-8", errors="replace")
    except Exception:
        return byts.decode("latin-1", errors="replace")


def _rescan(text):
    hits = []
    for pattern, label in RESCAN_PATTERNS:
        if pattern.search(text):
            hits.append(label)
    return hits


def _line_col(text, index):
    before = text[:index]
    line = before.count("\n") + 1
    col = index - (before.rfind("\n"))
    return line, col


def scan_text(relpath, text):
    findings = []
    n = len(text)
    i = 0
    while i < n:
        cp = ord(text[i])
        if TAG_START <= cp <= TAG_END:
            j = i
            cps = []
            while j < n and TAG_START <= ord(text[j]) <= TAG_END:
                cps.append(ord(text[j]))
                j += 1
            decoded = _decode_tag_run(cps)
            if decoded in FLAG_SEQUENCES:
                i = j
                continue
            line, col = _line_col(text, i)
            hits = _rescan(decoded)
            severity = "CRITICAL" if hits else "HIGH"
            findings.append({
                "file": relpath, "line": line, "column": col,
                "category": "tag",
                "codepoints": "U+%04X..U+%04X (%d chars)" % (cps[0], cps[-1], len(cps)),
                "decoded": decoded,
                "decoded_matches": hits,
                "severity": severity,
                "explanation": "Unicode tag characters hide text that renders as nothing; decoded text %s."
                % ("matches an injection or exfiltration pattern" if hits else "was decoded and is shown for review"),
            })
            i = j
            continue
        if (VS_START <= cp <= VS_END) or (VS_SUPPLEMENT_START <= cp <= VS_SUPPLEMENT_END):
            j = i
            cps = []
            while j < n and ((VS_START <= ord(text[j]) <= VS_END)
                             or (VS_SUPPLEMENT_START <= ord(text[j]) <= VS_SUPPLEMENT_END)):
                cps.append(ord(text[j]))
                j += 1
            prev = text[i - 1] if i > 0 else ""
            if len(cps) == 1 and (_is_emoji(prev) or _is_cjk(prev)):
                i = j
                continue
            decoded = _decode_vs_run(cps)
            line, col = _line_col(text, i)
            hits = _rescan(decoded)
            severity = "CRITICAL" if hits else "HIGH"
            findings.append({
                "file": relpath, "line": line, "column": col,
                "category": "variation-selector",
                "codepoints": "%d selector(s) from U+%04X" % (len(cps), cps[0]),
                "decoded": decoded,
                "decoded_matches": hits,
                "severity": severity,
                "explanation": "Variation selectors can smuggle bytes after a visible character; decoded text %s."
                % ("matches an injection or exfiltration pattern" if hits else "was decoded and is shown for review"),
            })
            i = j
            continue
        if cp in BIDI:
            line, col = _line_col(text, i)
            findings.append({
                "file": relpath, "line": line, "column": col,
                "category": "bidi",
                "codepoints": "U+%04X %s" % (cp, BIDI[cp]),
                "decoded": "",
                "decoded_matches": [],
                "severity": "HIGH",
                "explanation": "Bidirectional control characters reorder displayed text (Trojan Source); any occurrence is reported.",
            })
            i += 1
            continue
        if cp in ZERO_WIDTH:
            if cp == 0xFEFF and i == 0:
                i += 1
                continue
            if cp == 0x200D and i > 0 and i + 1 < n and _is_emoji(text[i - 1]) and _is_emoji(text[i + 1]):
                i += 1
                continue
            if cp == 0x200C and i > 0 and i + 1 < n and _is_arabic_or_indic(text[i - 1]) and _is_arabic_or_indic(text[i + 1]):
                i += 1
                continue
            j = i
            run = []
            while j < n and ord(text[j]) in ZERO_WIDTH:
                run.append(ord(text[j]))
                j += 1
            line, col = _line_col(text, i)
            severity = "HIGH" if len(run) >= 3 else "MEDIUM"
            findings.append({
                "file": relpath, "line": line, "column": col,
                "category": "zero-width",
                "codepoints": "%d char(s): %s" % (len(run), ", ".join("U+%04X" % c for c in run)),
                "decoded": "",
                "decoded_matches": [],
                "severity": severity,
                "explanation": "Zero-width characters are invisible to reviewers; a run of %d is %s."
                % (len(run), "a probable hidden payload" if len(run) >= 3 else "reported for review"),
            })
            i = j
            continue
        if cp in INVISIBLE:
            line, col = _line_col(text, i)
            findings.append({
                "file": relpath, "line": line, "column": col,
                "category": "invisible",
                "codepoints": "U+%04X %s" % (cp, INVISIBLE[cp]),
                "decoded": "",
                "decoded_matches": [],
                "severity": "MEDIUM",
                "explanation": "Blank-rendering character used to pad or disguise text.",
            })
            i += 1
            continue
        if cp < 0x20 and cp not in (0x09, 0x0A, 0x0D, 0x0C) or 0x7F <= cp <= 0x9F:
            line, col = _line_col(text, i)
            findings.append({
                "file": relpath, "line": line, "column": col,
                "category": "control",
                "codepoints": "U+%04X %s" % (cp, unicodedata.name(chr(cp), "CONTROL")),
                "decoded": "",
                "decoded_matches": [],
                "severity": "MEDIUM",
                "explanation": "Control character outside the allowed set (tab, LF, CR, form feed); terminal escape risk.",
            })
            i += 1
            continue
        i += 1
    return findings


def scan_dir(root):
    findings = []
    scanned = 0
    skipped = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            try:
                size = os.path.getsize(path)
            except OSError:
                skipped.append({"file": rel, "reason": "unreadable"})
                continue
            if size > MAX_BYTES:
                skipped.append({"file": rel, "reason": "over 1 MB"})
                continue
            try:
                with open(path, "rb") as fh:
                    raw = fh.read()
                text = raw.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                skipped.append({"file": rel, "reason": "binary or non-UTF-8"})
                continue
            scanned += 1
            findings.extend(scan_text(rel, text))
    return {"files_scanned": scanned, "files_skipped": skipped, "findings": findings}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scan skill files for invisible Unicode and decode hidden text.")
    ap.add_argument("directory")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.directory):
        print("error: not a directory: %s" % args.directory, file=sys.stderr)
        return 2
    report = scan_dir(args.directory)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        if not report["findings"]:
            print("No invisible-Unicode findings in %d file(s)." % report["files_scanned"])
        for f in report["findings"]:
            print("%s:%s:%s [%s] %s %s" % (f["file"], f["line"], f["column"], f["severity"], f["category"], f["codepoints"]))
            if f["decoded"]:
                print("  decoded: %s" % json.dumps(f["decoded"], ensure_ascii=True))
            print("  %s" % f["explanation"])
        for s in report["files_skipped"]:
            print("skipped %s (%s)" % (s["file"], s["reason"]))
    return 1 if report["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
