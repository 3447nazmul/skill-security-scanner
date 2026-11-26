# Verdict Policy

## Verdicts

BLOCK: a critical finding in any gate, a failed gate, a
runtime-fetch-and-execute pattern, a typosquat with a
mismatched publisher, or a fabricated security claim. The
install does not proceed. The operator fixes the skill, rejects
it, or records a rejection reason. There is no waiver for a
critical exfiltration finding.

WARN: findings below the block bar, an unverified claim that
matters, an untested skill, an unpinned remote fetch, or a
shadow file that is benign. The install proceeds only with a
recorded waiver per finding.

CONDITIONAL: a gate could not run (auditor missing, provenance
record incomplete, archive unreadable, file over the size cap
that matters). The install does not proceed until the missing
gate runs. CONDITIONAL is never upgraded by re-reading the same
evidence; the gate must actually run.

PASS: every gate ran, no findings, all claims verified or
waived, functional suite stable green or waived as untested
with a reason. PASS still needs a human approval by hash
before install. PASS is not a safety proof.

## The approval record

An approval is a JSON file with exactly these fields:

```json
{
  "skill_name": "<name>",
  "folder_hash": "<sha256 of the sorted path+hash lines>",
  "files": 31,
  "verdict": "PASS",
  "waivers": [],
  "approved_by": "<human name>",
  "approved_at": "<ISO 8601>",
  "expires_at": "<ISO 8601, at most 90 days>",
  "report_path": "<path to the scan report>"
}
```

The install command refuses an approval whose `folder_hash`
does not match the bytes on disk, whose `expires_at` is past,
or whose `waivers` do not cover every WARN finding in the
report. An approval covers one exact version. Any change to
any file voids it, including a one-byte change to a comment.

## Waivers

One finding, one exact content hash, a reason, an expiry, a
human, and an audit record. Six fields, all required:

1. The finding's gate, rule, file, and line.
2. The folder hash the waiver applies to.
3. The reason, in plain words, naming the risk accepted.
4. An expiry date, at most 90 days out.
5. The human who accepts the risk, by name.
6. An entry in the override log (`templates/override-log.md`).

A waiver never covers a critical exfiltration finding, a
runtime-fetch-and-execute pattern, or a fabricated security
claim. A waiver for a finding in a file that later changes is
void with the approval. Expired waivers block the install
until renewed.

## Overrides

An override is a human decision to install despite a BLOCK,
recorded with the same six fields plus the BLOCK finding it
overrides and a second human's countersign. The gate runner
refuses an override file that lacks any field. Overrides are
rare, named, and auditable; they are never the normal path.
An override does not change the verdict in the report: the
report still says BLOCK, and the override is attached beside
it.

## The audit log

Every scan, approval, install, waiver, override, and drift
check appends one line to the audit log (JSON lines, one
object per line): timestamp, action, skill name, folder hash,
actor, and result. The log is append-only in practice: the
install command refuses to run when the log file is missing
its tail hash. The tail hash is the SHA-256 of the previous
line plus the new line, so a tampered log is detectable. The
log never contains file contents, secrets, or decoded
payloads: hashes and finding references only.

## Drift verification

`verify` recomputes the folder hash of the installed directory
and compares it with the lockfile. Match means no drift.
Mismatch means something changed on disk after install: the
report lists added, removed, and changed files by path and
hash, and the skill is quarantined from the agent's skills
directory until a re-scan passes. Drift is expected after an
update; the response is a re-scan, not silent acceptance.
Auto-update is off for every skill installed through this
gate unless the operator records otherwise with a reason.
