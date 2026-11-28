#!/usr/bin/env python3
"""Normalize finding severities onto one scale for dataset counts.

Gate engines emit different severity vocabularies. Gate 1
restates the Verified Skill Auditor's native scale. Gate 1b
emits CRITICAL and HIGH. Gates 0, 2, 3, 4, and 5 emit BLOCK and
WARN, which is a verdict signal, not a severity. Counting
findings across gates needs one scale, so this module maps
every native value onto CRITICAL, HIGH, MEDIUM, or LOW.

The native value is never discarded: dataset rows carry both
the native severity and the normalized level. Unknown native
values map to MEDIUM; `known()` reports whether a value was in
the map, so callers can flag unmapped values instead of
silently accepting them. The mapping is documented in
references/severity-rubric.md.

Usage:
    python3 severity.py --gate 1 --severity CRITICAL
    python3 severity.py --list
"""

import argparse
import json
import sys

LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

_NATIVE_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "BLOCK": "HIGH",
    "FAIL": "HIGH",
    "WARN": "MEDIUM",
    "WARNING": "MEDIUM",
    "PASS": "LOW",
    "INFO": "LOW",
}

FALLBACK = "MEDIUM"


def known(native):
    """True when the native value has an explicit mapping."""
    return str(native).strip().upper() in _NATIVE_MAP


def normalize(gate, native):
    """Map one native severity to the common scale.

    `gate` is accepted for explicitness and for future per-gate
    rules; the current mapping is uniform across gates and is
    documented in references/severity-rubric.md.
    """
    _ = gate
    return _NATIVE_MAP.get(str(native).strip().upper(), FALLBACK)


def rubric():
    """The mapping table as data, for the CLI and for tests."""
    return [{"native": key, "level": value}
            for key, value in sorted(_NATIVE_MAP.items())]


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Normalize a finding severity to the common scale.")
    ap.add_argument("--gate", default="")
    ap.add_argument("--severity", default="")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args(argv)
    if args.list:
        print(json.dumps(rubric(), indent=2))
        return 0
    if not args.severity:
        print("error: --severity is required unless --list is given",
              file=sys.stderr)
        return 3
    print(normalize(args.gate, args.severity))
    return 0


if __name__ == "__main__":
    sys.exit(main())
