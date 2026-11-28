# METHODS.md: How the skill-security study is measured

Written for a reviewer. Plain words, no skipped steps. This
document describes the instrument and the procedure. The corpus
itself (which skills, chosen how) is fixed in Phase 2 under
separate approval and recorded in the corpus manifest; nothing
in this file invents a corpus.

## Research question

How safe are the public skills and tools that AI agents
install? Measured as the share of sampled public skills with
security findings, by gate and by normalized severity, with
every finding traceable to file, line, and evidence.

## Instrument

The scanner is skill-security-scanner (this skill), version
recorded in every report manifest. Six gates run in order on
each skill: inventory (0), static scan (1, the Verified Skill
Auditor as a subprocess), unicode decode and re-scan (1b),
provenance (2), claims and QC (3), sandboxed functional tests
(4), and composition (5, across a set). Verdicts are PASS,
WARN, BLOCK, or CONDITIONAL, computed from gate statuses only.
A clean scan is evidence, never clearance: the disclaimer is
restated in every report, every dataset summary, and every
paper draft.

The scanner is stdlib-only Python, makes no network calls, and
never executes skill code except in Gate 4, inside a temp
sandbox copy with a scrubbed environment. The scanner version,
the run id, the timestamp, the Python version, the platform,
and the auditor path are recorded in every report manifest, so
any run can be re-run and compared.

## Procedure

1. Fix the corpus: source, inclusion criteria, and collection
   date go in a corpus manifest before scanning starts. No
   skill is added or removed after scanning starts without a
   new manifest version and a note saying why.
2. Scan with `scripts/batch_scan.py`. One JSONL row per skill,
   one summary JSON. Rows carry folder hashes, gate statuses,
   native and normalized severities, and the full finding list
   with evidence.
3. Reproducibility check: re-run the whole batch over the same
   bytes. Verdicts and finding counts must match exactly; only
   timestamps and run ids change. Any mismatch stops the study
   until the cause is found and recorded.
4. Manual review: every BLOCK and CRITICAL finding goes through
   the two-pass review in references/review-protocol.md. Only
   CONFIRMED findings count in the confirmed totals; UNCERTAIN
   findings are listed separately and never folded into the
   headline counts.
5. Disclosure: any live vulnerability follows
   references/disclosure-policy.md (author notified first,
   waiting period, logged) before any public mention.
6. Aggregation: counts are computed from the dataset files by
   script, never by hand. The aggregation script and its output
   are kept with the dataset.

## Severity

Findings are counted on the normalized scale in
references/severity-rubric.md (CRITICAL, HIGH, MEDIUM, LOW),
with native severities kept beside them. Gates 0, 2, 3, 4,
and 5 emit only BLOCK/WARN, so their normalized levels are
coarse; that limitation is stated wherever normalized counts
are reported, with the gate mix named.

## Limitations

- Static analysis only. Runtime-fetch payloads, packed
  payloads, and behavior that appears only at runtime beat
  static scans; the instrument says so in every report.
- Pattern matching misses paraphrased manipulation and novel
  tricks. The auditor's own limits apply to Gate 1 and are
  stated in every report.
- No data-flow analysis: the scanner does not track data from
  a read to a send. Composition risk across skills is checked
  only by Gate 5's stated rules.
- Provenance is partly manual: the operator verifies account
  age, commit history, and star history by hand from the
  playbook; the script validates consistency only.
- Non-English instructions, binaries, archives, and files over
  1 MB are listed as unscanned with reasons; their contents are
  not judged.
- One instrument, one run: results describe what this scanner
  version found, not an absolute safety verdict on any skill.

## Ethics

No human subjects. No private data: only public skills are
scanned, and reports carry hashes and finding references, never
file contents beyond the quoted evidence line. Live
vulnerabilities are disclosed to authors first. The dataset,
the scanner code, and the aggregation code are published open
with the paper so any result can be checked.

## Availability

Scanner code: the skill-security-scanner repo. Dataset schema:
references/dataset-schema.md. Corpus manifest: kept with the
dataset. Paper preprint: posted free with a DOI before journal
submission.
