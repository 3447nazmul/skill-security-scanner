---
name: skill-security-scanner
description: "The install gate for third-party agent skills: scan every skill before it is trusted, approve the exact content by hash, install exactly the approved bytes, pin them in a lockfile, and re-verify for drift. Static scan, unicode smuggling decode, provenance and typosquat checks, claims and QC review, sandboxed functional tests, multi-skill composition check, and a hash-bound install lifecycle. A clean scan is evidence, never clearance."
---

# Skill Security Scanner

**No skill installs without a scan.** A skill is a folder of
instructions plus scripts that your agent reads and runs with your
own permissions. Registries do not vet what they list. This skill is
the gate between "I found a skill" and "my agent trusts it": it
scans, it proves what was reviewed, it installs exactly the bytes
that were reviewed, and it notices when those bytes change.

## The rule

1. Scan first, install second. Never the other way round.
2. A human approves the exact content, by its hash. An approval
   covers one exact version. Any change voids it.
3. Install exactly the approved bytes, atomically. Nothing the
   skill contains is ever run during install.
4. Pin the install in `skills.lock.json`. Verify for drift on a
   schedule and after every update. An update is a new skill: it
   is scanned from zero.
5. Never install on a scanner failure. An engine that errors, a
   gate that cannot run, or a file that cannot be read is a stop,
   not a pass.
6. A clean scan is evidence, never clearance. Scanners catch what
   they know. Read the SKILL.md yourself before the final approval,
   and keep the report with the install.

## The six gates

Every scan runs the gates in order. A gate that cannot run is
recorded as NOT RUN and caps the verdict at CONDITIONAL, unless
the gate does not apply to the input (Gate 5 needs a set of two
or more skills; a single-skill scan records it as NOT
APPLICABLE, stated in the report, with no cap). No gate
is ever silently skipped.

| Gate | Name | What it does | Tool |
|---|---|---|---|
| 0 | Inventory | Enumerate every file, hash each one (SHA-256), flag symlinks, path traversal, oversized files, binaries, and archive contents | `gate_runner.py` |
| 1 | Static scan | The existing Verified Skill Auditor, invoked as a subprocess: 14 checks for injection, exfiltration, credential access, hidden instructions, obfuscation, secrets, and the lethal-trifecta combination | `gate_runner.py` + `skill-auditor` |
| 1b | Unicode decode | Find invisible Unicode (tag chars, variation selectors, zero-width runs, bidi overrides), decode the hidden text, and re-scan the decoded text | `unicode_scan.py` |
| 2 | Provenance | Publisher and identity: name consistency, typosquat distance against known skills, commit-SHA pinning, source URL, license | `provenance_check.py` |
| 3 | Claims and QC | Extract every number, claim, and link from the skill text into a review list; the operator verifies each against its source before approval | `extract_claims.py` |
| 4 | Functional tests | Syntax-check every script, then run the skill's own test suite in a temp sandbox with a scrubbed environment and a timeout; run twice for determinism | `run_functional_tests.py` |
| 5 | Composition | Across a SET of installed skills: combined lethal trifecta, duplicate names, overlapping hooks, conflicting grants | `composition_check.py` |

The install lifecycle lives outside the gates: approve, install,
pin, verify. See `references/verdict-policy.md`.

## Commands

```text
scan <path>                 full six-gate scan, markdown report
scan <path> --json          full six-gate scan, JSON report
scan <path> --auditor <path-to-audit.py>
                            Gate 1 engine location (default: sibling
                            ../skill-auditor/scripts/audit.py)
provenance <path> --record <provenance.json>
                            Gate 2 only
claims <path>               Gate 3 only, review CSV to stdout
functional <path>           Gate 4 only
compose <dir1> <dir2> ...   Gate 5 only, across installed skills
approve <path> --by <name>  record a hash-bound approval
install <path> --to <dir> --approval <approval.json>
                            install exactly the approved bytes
verify --lock <skills.lock.json> --dir <installed-dir>
                            drift check against the pin
rescan <installed-dir>      full scan of an installed skill
```

## Research mode

For measuring many skills at once, with a dataset a reviewer
can re-run:

```text
batch_scan --corpus <dir> --out <dataset.jsonl>
           [--summary <summary.json>]
           [--manifest <corpus-manifest.json>]
```

Each immediate subdirectory with a SKILL.md is one corpus item,
scanned by the same gate runner with the same verdict rules.
One JSONL row per skill, one summary JSON. Rows carry folder
hashes, gate statuses, native and normalized severities, and
the full finding list. The run manifest (scanner version, run
id, timestamp, Python, platform, auditor path) is in every
report and in the summary. Schema:
`references/dataset-schema.md`. Severity scale:
`references/severity-rubric.md`. Method, reproducibility, and
limitations: `METHODS.md`.

Two rules govern research use. First, every BLOCK and CRITICAL
finding goes through the two-pass review in
`references/review-protocol.md` before it counts as confirmed.
Second, a live vulnerability follows
`references/disclosure-policy.md`: the author is notified
first, with a waiting period, before any public mention. A
dataset without a corpus manifest is not a sampled corpus:
its summary says so, and no sampling claim may be made from it.

## Gate 1: the static scan is not re-implemented here

Gate 1 invokes the Verified Skill Auditor (`skill-auditor`
v0.2.0, `scripts/audit.py`) as a subprocess and reads its JSON
report. This skill does not duplicate its 14 rules. If the
auditor is not found at the given path, Gate 1 is recorded as
NOT RUN, the verdict caps at CONDITIONAL, and the report says
so. The auditor's own limits apply and are stated in every
report: pattern matching misses paraphrased manipulation and
novel tricks, it never tracks data flow, and it never runs the
skill. Gates 2 to 5 exist because of those limits, not instead
of them.

## Gate 1b: decode before you judge

Invisible Unicode is a hiding place, not a finding by itself. The
unicode scan reports three things per run: the code points found,
the decoded text, and whether the decoded text itself matches an
injection or exfiltration pattern. Tag characters (U+E0000 to
U+E007F) decode to ASCII. Variation selectors decode to bytes.
A decoded payload is attacker-controlled text: the report shows
it escaped, never executes it, and never sends it anywhere. A
single byte-order mark at the very start of a file, a zero-width
joiner inside an emoji sequence, and a variation selector after
an emoji are legitimate and are not flagged. Anything else in
these ranges is reported. See `references/threat-catalog.md`.

## Gate 2: provenance is checked, never assumed

A skill's name, publisher, and source are claims like any other.
The provenance gate checks that the name in the frontmatter, the
name in `skill.yaml`, and the directory name agree; measures
edit distance against a bundled list of known skill names and
flags near-misses (typosquat); requires a full 40-character
commit SHA when a source commit is claimed (branches and tags
are not pins); checks the source URL host against the claimed
publisher; and requires a license file. It makes no network
calls: the operator supplies a provenance record
(`provenance.json`), the script validates its consistency, and
the playbook in `references/provenance-checks.md` lists what the
operator verifies by hand (account age, commit history, star
history) before approval. Publisher checks never prove
benevolence. They catch impersonation.

## Gate 3: claims are a review list, not a verdict

The claims extractor pulls numbers, percentages, counts, and
superlatives ("official", "verified", "10x", star counts), plus
every URL, out of the skill text with file and line. It never
judges truth: a number without a source is a review item, and
the operator verifies each item against its source or marks it
UNVERIFIED. The Snyk title trap is the standing example: a page
title reading "1,467 Malicious Payloads" whose body says 1,467
is the count of skills with any flaw and 76 is the
confirmed-malicious count. Copying the title overstates the
confirmed count about 19 times. Every number in a scan report
carries its source. See `references/scan-gates.md`.

## Gate 4: functional tests run in a sandbox, not on your machine

The functional gate copies the skill to a temp directory, scrubs
the environment (no tokens, keys, or secrets pass through; HOME
points at the temp dir; PATH is minimal), applies a timeout per
command, and then syntax-checks every script
(`python3 -m py_compile`, `node --check`, `bash -n`) and runs
the skill's own test suite if it has one. It runs the suite
twice and compares the results: a flaky suite is reported as
flaky, not passed. It never runs the skill's install steps, never
touches the real home directory, and never claims the skill is
safe because its tests pass. Tests passing proves the skill
works as its author tested it. Safety is Gates 0 to 3 and 5.
See `references/sandbox-rules.md`.

## Gate 5: skills combine

Two individually clean skills can form an unsafe chain: one
reads an inbox, another sends mail anywhere, and together they
complete the lethal trifecta. The composition gate takes the
directories of the skills already installed plus the candidate
and checks the combination: credential reads plus network plus
injection surface across the set, duplicate skill names,
overlapping hooks, and conflicting tool grants. A composition
finding blocks the install of the candidate until the operator
decides the combination is intended and records why.

## Verdicts

| Verdict | Meaning | Install? |
|---|---|---|
| BLOCK | A critical finding, a failed gate, or a runtime-fetch-and-execute pattern | No. Fix or reject. |
| WARN | Findings below the block bar, or an unverified claim that matters | Only with a recorded waiver per finding |
| CONDITIONAL | A gate could not run, or the auditor was absent | No, until the missing gate runs |
| PASS | No findings in any gate that ran, all gates ran | Yes, with human approval by hash |

Waivers follow the skill-scout rule: one finding, one exact
content hash, a reason, an expiry, a human, and an audit record.
Never for a critical exfiltration finding. An override without
all six fields is not an override; it is an unrecorded install,
and the gate refuses it. Full policy in
`references/verdict-policy.md`.

## Runtime evasion, stated plainly

Some payloads only act at runtime: a skill that behaves during
review and fetches instructions from a remote URL later, a
payload fetched from a DNS TXT record, a self-extracting packer
that beat every scanner it was tested against. No static gate
sees those. The defenses here are structural, not clever: any
script that fetches remote content AND executes it is a BLOCK;
any remote fetch is a WARN with the URL pinned in the report;
the install is pinned by hash; drift is verified; updates are
re-scanned from zero; and the report always ends with the
disclaimer that a clean scan is not proof of safety. If a skill
needs to fetch at runtime to work, that need is stated in the
report and the operator decides with eyes open.

## What this skill never does

- It never runs skill code during Gates 0 to 3 or 5. Only Gate
  4 executes anything, and only in a sandbox copy.
- It never sends a file, a finding, or a report anywhere. All
  scripts are local and stdlib-only. No API key, no network.
- It never calls a skill "malicious" from a scan alone. It names
  the gate, the rule, the file, the line, and the evidence, and
  a human decides intent.
- It never invents a number. Every statistic in a report carries
  its source, checked at build time and re-checked at scan time
  only from the supplied provenance record.
- It never installs on `--yes`, on a scanner failure, or on a
  missing gate. There is no quiet mode that skips approval.

## Files

- `references/threat-catalog.md`: 14 threats with the 2026
  evidence for each, and what each gate does about it.
- `references/scan-gates.md`: each gate's checks, commands, and
  pass conditions in full.
- `references/verdict-policy.md`: verdicts, waivers, overrides,
  and the audit log format.
- `references/sandbox-rules.md`: how Gate 4 runs code safely.
- `references/provenance-checks.md`: what the operator verifies
  by hand, and what the script validates.
- `references/known-scanners.md`: SkillSpector, SkillEvaluator,
  skill-scout, skill-customs, unicode-smuggling-guard, repotrap:
  what each covers and when to use it alongside this gate.
- `references/severity-rubric.md`: the one severity scale for
  dataset counts, the native-to-level mapping, and the
  coarse-engine limitation.
- `references/dataset-schema.md`: the batch-scan row and summary
  schemas, field by field.
- `references/disclosure-policy.md`: responsible disclosure for
  live vulnerabilities: author first, waiting period, logged.
- `references/review-protocol.md`: two-pass manual review of
  BLOCK and CRITICAL findings before they count as confirmed.
- `METHODS.md`: research method, reproducibility, limitations,
  and ethics for the skill-security study.
- `scripts/`: `gate_runner.py`, `unicode_scan.py`,
  `provenance_check.py`, `extract_claims.py`,
  `run_functional_tests.py`, `install_gate.py`,
  `composition_check.py`, `batch_scan.py`, `severity.py`.
  All stdlib-only.
- `templates/`: scan report, lockfile, approval record,
  override log, install decision, disclosure record,
  finding review.
- `examples/`: a clean skill (PASS), an injected skill (BLOCK),
  and a fake-proof skill (WARN/BLOCK) with their scan reports.
