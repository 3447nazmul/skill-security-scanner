# Skill Security Scanner

The install gate for third-party agent skills. Scan every skill
before it is trusted, approve the exact content by hash, install
exactly the approved bytes, pin them in a lockfile, and re-verify
for drift.

## Use it

```sh
python3 scripts/gate_runner.py scan <path-to-skill>
python3 scripts/gate_runner.py scan <path-to-skill> --json
python3 scripts/gate_runner.py scan <path-to-skill> --auditor <path-to-audit.py>
```

Gate 1 invokes the Verified Skill Auditor (`skill-auditor`
v0.2.0) as a subprocess. If the auditor is not found, Gate 1 is
recorded as NOT RUN and the verdict caps at CONDITIONAL. The
default auditor path is the sibling directory
`../skill-auditor/scripts/audit.py` relative to this skill's
folder; pass `--auditor` to point elsewhere.

All scripts are local and stdlib-only. No API key, no network,
nothing is sent anywhere.

## The gates

0. Inventory: file list plus SHA-256 hashes, symlink, traversal,
   oversized, and binary checks.
1. Static scan: the Verified Skill Auditor's 14 checks.
1b. Unicode decode: invisible characters found, decoded, and
    re-scanned.
2. Provenance: name consistency, typosquat distance, commit-SHA
   pinning, source URL, license.
3. Claims and QC: every number, claim, and link extracted into a
   review list for the operator to verify.
4. Functional tests: syntax checks plus the skill's own test
   suite, run twice in a temp sandbox with a scrubbed
   environment.
5. Composition: the lethal trifecta and grant conflicts across
   a set of installed skills.

Then the lifecycle: approve by hash, install exact bytes, pin in
`skills.lock.json`, verify drift, re-scan on update.

## Verdicts

BLOCK stops the install. WARN needs a recorded waiver per
finding. CONDITIONAL means a gate could not run. PASS still
needs a human approval by hash. A clean scan is evidence, never
clearance: runtime-fetch payloads and packed payloads can beat
static scans, so pinning, drift checks, and re-scans are part of
the gate, not extras.

## What it is not

It is not a replacement for the Verified Skill Auditor: Gate 1
IS that auditor. It is not a quality rater: a good score says
nothing about safety, and this skill says so. It is not a
sandbox for running untrusted code casually: Gate 4 runs only
the skill's own tests, only in a temp copy, only with a
scrubbed environment and a timeout.

## Files

`SKILL.md` is the playbook. `references/` holds the threat
catalog, the gate details, the verdict policy, the sandbox
rules, the provenance checklist, the known-scanner survey, the
severity rubric, the dataset schema, the disclosure policy,
and the review protocol. `METHODS.md` holds the research
method. `scripts/` holds the nine stdlib-only tools.
`templates/` holds the report, lockfile, approval, override,
decision, disclosure, and review forms. `examples/` holds three
worked skills with their scan reports: clean, injected, and
fake-proof.

## Why this gate exists (December 2026 - January 2027)

Malicious skills went industrial in December 2026: JFrog's
LeaderboardCoup disclosure counted roughly 9,000-10,000 counterfeit
skills on skills.sh with over 101 million faked install counts,
spoofing popular names to drop a Windows infostealer; Vercel's
21 Dec bulletin and OpenClaw's 23 Dec pause of skills.sh listings
followed. A familiar name, a high ranking, and a passing scan each
failed as proof of safety - which is why this gate approves exact
bytes by hash and re-verifies for drift instead of trusting a
listing. It did not end there: on 1 Jan 2027 Neo Security reported
a new wave of 799 skills in 102 live GitHub repositories that were
published clean and poisoned about seven hours later, within a
13-minute window - a one-time scan of a clean first version would
have passed every one. The measurement study behind this scanner is published:
Haque, M. N. (2026), "How safe are the public skills AI agents
install? A three-frame measurement study", Zenodo,
doi:10.5281/zenodo.25646132 (CC BY 4.0).

## Research mode

`scripts/batch_scan.py` scans a whole corpus directory into a
JSONL dataset plus a summary JSON, with one shared run id and
an optional corpus manifest (source, inclusion criteria,
collection date, per-skill source URL and commit). Severity
counts use the normalized scale in
`references/severity-rubric.md`; the method, reproducibility
check, and limitations are in `METHODS.md`. BLOCK and CRITICAL
findings need the two-pass review before they count as
confirmed, and live vulnerabilities follow the disclosure
policy: author first, waiting period, logged.
