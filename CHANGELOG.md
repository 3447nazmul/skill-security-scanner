# Changelog

## 0.2.3, 2027-01-02

Documentation only; no verdict rule, severity, or finding count
changed, and skill.yaml stays 0.2.1 until a code change ships.

- README: 1 Jan 2027 Neo Security wave (799 skills in 102 live
  GitHub repositories, published clean then poisoned within a
  13-minute window) added to the threat note.

## 0.2.2, 2026-12-26

Documentation only; no verdict rule, severity, or finding count
changed, and skill.yaml stays 0.2.1 until a code change ships.

- README: December 2026 LeaderboardCoup campaign note (JFrog
  disclosure, ~9,000-10,000 counterfeit skills.sh listings, 101M+
  faked installs; Vercel 21 Dec bulletin; OpenClaw 23 Dec pause)
  and citation of the published measurement study
  (doi:10.5281/zenodo.25646132).

## 0.2.1, 2026-12-12

Wording and attribution only; no verdict rule, severity, or
finding count changed. Paper results stay tied to scanner
v0.2.0; a re-scan under 0.2.1 is a new versioned run.

- Threat catalog: T1 91% reattributed to Snyk ToxicSkills
  (76 confirmed skills, industry report 5 Feb 2026); T12
  54.1% located to Liu et al. 2026 section 4.2; T14 shadow
  features completed with the Level 2 middle value and the
  115/157 total (Liu et al. section 4.3); Schmotz citation
  corrected to three authors (arXiv:2510.26328). T13
  unchanged.
- Review protocol: CONDITIONAL-verdict handling, Option A
  decided 2 Dec 2026, with the Pass 2 split by missing
  gate and one documented retry per NOT RUN gate.
- Gate 4: one explanation per suite state (no suite, flaky,
  blocked dependency) in the gate runner and scan-gates
  doc; status and severity unchanged. Four new tests cover
  the three states.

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
