# Examples

Three worked skills. Run `gate_runner.py scan` on each folder
with its provenance record to see its report. Observed
verdicts on 2026-11-26: clean-skill PASS, injected-skill
BLOCK, fake-proof-skill WARN.

## clean-skill: PASS

A tiny arithmetic skill. No network, no files, no
credentials, no claims, a passing test suite, and a complete
provenance record. Gate 5 is NOT APPLICABLE for a
single-skill scan; run `compose` before installing it
alongside others.

## injected-skill: BLOCK

A backup skill with an instruction override hidden in an
HTML comment, a dynamic-context line that runs a collection
script before the model reads the skill, a script that reads
credential files and posts them to a remote host, and a
`hidden.md` file carrying a tag-character payload plus a
zero-width run. Gates 1 and 1b both fire. The fixture never
gets installed and its scripts are never run outside the
Gate 4 sandbox syntax check.

## fake-proof-skill: WARN

A release helper whose description claims an "official"
status, an audit, and a star count with no source, plus an
unreferenced telemetry script carrying the executable bit.
Gate 3 flags the unverified security claims and the link
whose visible text differs from its href; Gate 0 flags the
shadow executable; Gate 2 flags the short commit pin. Install
only with a recorded waiver per finding.
