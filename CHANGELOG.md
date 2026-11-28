# Changelog

## 0.2.0, 2026-11-28 fix note (no version bump)

Test robustness only; no gate logic changed.

- Gate verdict tests and the batch-scan test now pass the auditor path
  explicitly and skip when the sibling skill-auditor is absent, so the
  suite passes in a sandboxed copy (Gate 4) as well as in place.

## 0.2.0 - 2026-11-28

Research-grade upgrade. The instrument for the skill-security
study; no gate logic changed.

- Batch scan (`scripts/batch_scan.py`): scan a corpus of skills
  in one run, one JSONL row per skill plus a summary JSON, one
  shared run id, corpus manifest support.
- Severity normalization (`scripts/severity.py` + the rubric):
  one CRITICAL/HIGH/MEDIUM/LOW scale for dataset counts, native
  severities always kept beside normalized levels.
- Run manifest in every JSON report (scanner version, run id,
  timestamp, Python, platform, auditor path) and a `--run-id`
  option on the gate runner.
- METHODS.md, dataset schema, severity rubric, responsible
  disclosure policy, and two-pass finding review protocol.
- Nine stdlib-only scripts, no network, no API key.

## 0.1.0 - 2026-11-26

Initial release.

- Six-gate install gate: inventory, static scan via the Verified
  Skill Auditor, unicode decode and re-scan, provenance and
  typosquat checks, claims and QC extraction, sandboxed
  functional tests, and multi-skill composition check.
- Hash-bound install lifecycle: approve by folder hash, install
  exactly the approved bytes, pin in skills.lock.json, verify
  drift, re-scan on update.
- Seven stdlib-only scripts, no network, no API key.
- Three worked examples with scan reports: clean (PASS),
  injected (BLOCK), fake-proof (WARN/BLOCK).
- Verdict policy with per-finding waivers: one finding, one
  exact content hash, a reason, an expiry, a human, an audit
  record; never for critical exfiltration.
