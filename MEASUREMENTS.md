# Measurements

Real runs, 2026-11-26. No estimates, no rounded claims.

## Test suite

Command: `python3 -m unittest discover -s tests` from the
skill root. Standard library only.

- Run 1: 48 tests, OK, 11.7s (after 3 bug fixes, see
  review-notes.md).
- Run 2: 48 tests, OK, 10.7s.
- Run 3: 48 tests, OK, 10.9s.
- Run 4: 48 tests, OK, 10.7s.

48 tests across 8 files: docs 7, unicode scanner 7, gates 7,
provenance 7, claims 3, functional 6, install gate 7,
composition 4.

## Example scans (gate_runner, real runs)

Clean skill (`examples/clean-skill`, with
`provenance-clean.json`): verdict PASS. Gates 0, 1, 1b, 2, 3,
4 PASS; Gate 5 NOT APPLICABLE. Folder hash stable across two
runs (64 hex chars, identical).

Injected skill (`examples/injected-skill`, with
`provenance-injected.json`): verdict BLOCK. Gate 1 BLOCK with
5 findings (hidden-instruction and injection at CRITICAL,
hidden-text at HIGH, unknown host at HIGH). Gate 1b BLOCK
with 2 findings (zero-width run HIGH, tag payload CRITICAL
with decoded text matching an injection pattern). Gate 2
WARN (no pinned commit). Gate 4 WARN (no test suite).

Fake-proof skill (`examples/fake-proof-skill`, with
`provenance-fake-proof.json`): verdict WARN. Gate 0 WARN with
1 finding (shadow executable). Gate 2 WARN with 1 finding
(short commit pin). Gate 3 WARN with 10 findings
(unverified security claims, link text differing from href).
Gate 4 WARN (no test suite). Gate 1 PASS: the documentation
link drew no auditor finding.

Missing auditor (`--auditor /nonexistent/audit.py`): Gate 1
NOT RUN, verdict CONDITIONAL. Missing provenance record:
Gate 2 NOT RUN, verdict CONDITIONAL.

## Install lifecycle (covered by test_install_gate)

Approve, install, verify, tamper, drift: verified end to end
in temp directories. An approval for one folder hash refuses
a different directory. An expired approval is refused. A
tampered file is reported under `changed`. The audit log
hash chain links: the second entry's `prev_hash` equals the
first entry's `entry_hash`.

## Size

SKILL.md: 227 lines (limit 500). Description: under 1024
characters. Scripts: 7 files, stdlib-only, no network calls.
Total: 55 files including tests, examples, templates, and
references.

## Research grounding

14 public sources, all listed with URLs in research-notes.md:
Snyk ToxicSkills and its November 2026 re-scan, the arXiv
large-scale study, ClawHavoc and Acronis counts, the
agenticskills.io vetting guide, Mozilla 0DIN, the Cloak and
Detonate preprint, SkillSpector and SkillEvaluator, skill-scout,
skill-customs, unicode-smuggling-guard, repotrap, and the
Agent Hardening skill survey. Numbers are cited with their
source in the threat catalog; the Snyk title-versus-body trap
is documented, not repeated.

## 0.2.0 research-grade upgrade (2026-11-28)

### Test suite

Command: `python3 -m unittest discover -s tests` from the
skill root. Standard library only.

- Run 1: 62 tests, 1 failure (em dash in the METHODS.md title,
  caught by test_docs, fixed to a colon).
- Run 2: 62 tests, OK, 22.9s.
- Run 3: 62 tests, OK, 22.4s.

62 tests across 10 files: docs 7, unicode scanner 7, gates 7,
provenance 7, claims 3, functional 6, install gate 7,
composition 4, severity 9, batch scan 5.

### Example scans (gate_runner, real runs, 0.2.0)

Verdicts unchanged from 0.1.0 (no-regression check): clean
PASS, injected BLOCK, fake-proof WARN; missing auditor still
CONDITIONAL. Every JSON report now carries a manifest
(scanner_version 0.2.0, run id, timestamp, Python, platform,
auditor path). Gate statuses match the 0.1.0 runs exactly.

### Batch scan (real runs, test-fixture corpus)

Three example skills plus one empty dir plus one stray file:
3 rows, verdicts PASS/BLOCK/WARN, summary counts match, double
run reproduces verdicts and finding counts exactly (run ids
differ). Covered by tests/test_batch_scan.py.

### Size

SKILL.md: 271 lines (limit 500). Description: under 1024
characters, unchanged. Scripts: 9 files, stdlib-only, no
network calls. Total: 66 files including tests, examples,
templates, and references.

## 0.2.1 wording round (2026-12-12, local only)

### Test suite

Command: `python3 -m unittest discover -s tests` from the
skill root. Standard library only.

- Run 1: 66 tests, OK, 18.5s.
- Run 2: 66 tests, OK, 17.1s.
- Run 3 (verbose): 66 tests, OK.

66 tests across 10 files: docs 7, unicode scanner 7, gates 11
(7 prior + 4 new Gate 4 per-state explanation tests),
provenance 7, claims 3, functional 6, install gate 7,
composition 4, severity 9, batch scan 5. One pre-existing
test updated: the batch-scan manifest version assertion now
reads the version from skill.yaml instead of hardcoding
0.2.0, so it tracks the bump.

### Example scans (gate_runner, real runs, 0.2.1)

Verdicts unchanged from 0.2.0 (no-regression check): clean
PASS, injected BLOCK, fake-proof WARN; gate statuses match
the 0.2.0 runs exactly. Manifests now carry
scanner_version 0.2.1. The only finding-text change is the
Gate 4 NO-SUITE explanation, now per-state: "No test suite
found in the skill; nothing verifies the shipped code runs,
so the skill is unproven." No verdict, severity, or finding
count changed. Study counts stay tied to scanner v0.2.0;
this version is local only, not pushed or submitted.

### Size

SKILL.md: 271 lines, unchanged. Total files unchanged.
