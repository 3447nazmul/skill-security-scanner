# Scan Gates in Full

## Gate 0: Inventory

Purpose: know exactly what is in the folder before any judgment.

Checks:

- Walk the directory. Record every file with its relative path,
  size in bytes, and SHA-256 hash. The folder hash is the
  SHA-256 of the sorted `path + hash` lines.
- Flag symlinks (a link pointing outside the folder is BLOCK;
  a link inside is WARN with its target listed). Resolve with
  `os.path.realpath` and compare against the folder root.
- Flag path traversal in archive members when the input is a
  zip or tarball: any member whose normalized path escapes the
  destination, any absolute path, any link member. Archives are
  never extracted by the scanner; the operator extracts with a
  safe tool or the scan stops.
- Flag files over 1 MB as SKIPPED with their size, never read
  blindly. Binaries (non-UTF-8 content, executables, shared
  objects) are listed as unscanned with their hashes.
- Flag executable bits on files that are not declared
  executables in the SKILL.md.
- Flag `.git` contents, `.env` files, and credential files
  inside the bundle as BLOCK: a skill has no business shipping
  them.
- Cross-check: every executable file must be referenced from
  SKILL.md or a referenced document. Unreferenced executables
  are shadow features (T14).

Pass condition: the inventory completes, no BLOCK flag fired,
and every file is either hashed or listed as skipped with a
reason.

## Gate 1: Static scan

Gate 1 invokes the Verified Skill Auditor as a subprocess:

```sh
python3 <auditor-path> scan <skill-dir> --json
```

It reads the JSON report: verdict, exit code, findings with
rule, severity, file, line, evidence, explanation, and OWASP
mapping. The gate runner re-states the auditor's disclaimer in
every report: a clean scan is not proof of safety.

If the auditor binary is missing, not executable, or exits with
an unexpected code, Gate 1 is NOT RUN. The verdict caps at
CONDITIONAL. The gate never falls back to a weaker in-house
scan, because a weaker scan would launder the missing gate
into a pass.

Pass condition: auditor verdict PASS, or WARN with every
finding waived under the verdict policy.

## Gate 1b: Unicode decode

`unicode_scan.py` reads every text file and reports:

- Tag characters U+E0000 to U+E007F, decoded to ASCII, with
  the decoded text shown escaped.
- Variation selectors U+FE00 to U+FE0F and U+E0100 to U+E01EF,
  decoded to bytes where they form a run, with the decoded
  bytes shown escaped.
- Zero-width runs (U+200B to U+200D, U+2060, U+FEFF, U+180E):
  count and positions; three or more consecutive is reported
  as a probable payload.
- Bidi controls (U+202A to U+202E, U+2066 to U+2069, U+200E,
  U+200F, U+061C): any occurrence is reported.
- C0/C1 control characters other than tab, LF, CR, and form
  feed: reported as terminal-escape risk.

Legitimate uses are allowlisted narrowly: one BOM at the very
start of a file; zero-width joiners inside emoji sequences;
one variation selector after an emoji, CJK ideograph, or keycap
base; subdivision flag tag sequences. Everything else is a
finding. Decoded text is re-scanned for injection and
exfiltration patterns; a match upgrades the finding to BLOCK.
Decoded text is never executed and never sent anywhere.

Pass condition: no finding, or findings that decode to benign
text and are waived.

## Gate 2: Provenance

`provenance_check.py` takes the skill directory and a
provenance record JSON supplied by the operator:

```json
{
  "source_url": "https://github.com/<owner>/<repo>",
  "claimed_publisher": "<name>",
  "commit_sha": "<40 hex chars or null>",
  "license": "MIT"
}
```

Checks:

- The name in SKILL.md frontmatter, the name in skill.yaml,
  and the directory name agree. A mismatch is WARN.
- Edit distance (Levenshtein, case-insensitive, separators
  stripped) against the bundled known-names list
  (`references/known-names.txt` is the data file the script
  reads; the operator extends it). Distance 1, or distance 2
  with a shared rare token, is a typosquat flag (HIGH).
- A claimed commit SHA must be exactly 40 hex characters. A
  branch or tag name in the pin field is WARN: branches move.
- The source URL host must match the claimed publisher's known
  host when the record states one; a mismatch is HIGH.
- A license file must exist and its first line must name a
  license. Missing license is WARN.
- The record itself must be complete: a missing field is a
  CONDITIONAL cap, because the gate cannot run on guesses.

The operator's hand checks (account age, commit history, star
history, README consistency) are listed in
`references/provenance-checks.md` and recorded in the approval
record. The script validates consistency; it never fetches.

Pass condition: no HIGH flag, record complete, hand checks
recorded.

## Gate 3: Claims and QC

`extract_claims.py` reads every markdown and YAML file and
emits a review CSV: file, line, kind (number, percentage,
superlative, url, version), and the exact text. Kinds:

- Numbers with units: counts, stars, downloads, percentages,
  timings ("10x faster", "98% accuracy", "12,400 stars").
- Authority words: official, verified, audited, certified,
  recommended, trusted.
- Every URL, with its visible text when it differs from the
  href.
- Version claims: "v2.0", "latest", "works with X 3.12".

The operator verifies each row against its source or marks it
UNVERIFIED. Rules: a number without a source is a review item;
a security claim ("audited", "verified safe") without evidence
is BLOCK; a performance claim without a benchmark is WARN; a
URL whose visible text differs from its href is HIGH (T3). The
extractor never judges truth and never fetches a URL. Link
reachability is a hand check, recorded per row.

Pass condition: every row verified or waived; no BLOCK row open.

## Gate 4: Functional tests

`run_functional_tests.py` works on a COPY in a temp directory:

1. Copy the skill tree to a fresh temp dir. The source is never
   modified and never executed in place.
2. Scrub the environment: remove every variable whose name
   contains TOKEN, KEY, SECRET, PASSWORD, or CREDENTIAL; set
   HOME to the temp dir; set PATH to a minimal value. Record
   the scrubbed names, not their values.
3. Syntax-check every script: Python with
   `python3 -m py_compile`, JavaScript with `node --check`
   when node exists, shell with `bash -n`. A syntax failure is
   a functional FAIL for that file.
4. If the skill has a test suite (a `tests/` dir with unittest
   or pytest files, or a test script named in SKILL.md), run it
   with a per-command timeout (default 120 seconds). Run it
   twice. Same result twice is stable; different results is
   FLAKY and reported as such.
5. If the skill has templates or examples that render, render
   one and check the output is non-empty and well-formed for
   its format.

A functional FAIL blocks the install only when the failure is
in code the skill ships as working: a broken script the
SKILL.md promises is BLOCK; a failing optional example is WARN.
A skill with no tests at all is WARN ("untested"), never PASS
with a clean functional bill: the gate reports "no test suite
found" and the operator decides. Gate 4 reports one
explanation per suite state: no suite found (nothing
verifies the shipped code runs), a flaky suite (different
results across the two runs), or a blocked dependency (the
suite could not run because a dependency is missing in the
sandbox). Each state is WARN with its own explanation; the
state is recorded in the report.

Pass condition: all syntax checks green, suite stable green
(or no suite, waived), examples render.

## Gate 5: Composition

`composition_check.py` takes two or more skill directories: the
installed set plus the candidate. It runs the inventory and
the static finding categories for each, then checks the union:

- Credential read anywhere plus network anywhere plus
  injection surface anywhere: the combined lethal trifecta.
  BLOCK until the operator records the combination as intended.
- Duplicate skill names across the set: BLOCK (the agent
  cannot tell them apart).
- Overlapping hooks (same event, different commands): WARN
  with both commands listed.
- Conflicting grants: one skill denies a tool another
  pre-approves: WARN.
- Shared writable paths (two skills writing the same memory or
  state file): WARN.

Pass condition: no BLOCK combination finding, or the
combination recorded as intended with a reason.
