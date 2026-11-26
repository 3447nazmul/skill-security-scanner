# Provenance Checks

The script validates consistency. The operator verifies the
rest by hand. Both halves are recorded in the approval record.

## What the script validates

Given a provenance record JSON (source URL, claimed publisher,
commit SHA or null, license), `provenance_check.py` checks:

- Name agreement: SKILL.md frontmatter name, skill.yaml name,
  and directory name. A mismatch is WARN with all three values
  shown.
- Typosquat distance: Levenshtein distance against the bundled
  known-names list, case-insensitive, separators stripped.
  Distance 1 is a flag. Distance 2 with a shared rare token
  (a token longer than 4 characters appearing in both names)
  is a flag. The bundled list lives in
  `references/known-names.txt`; the operator extends it with
  every skill they trust, one name per line.
- Pin format: a claimed commit SHA must be exactly 40 hex
  characters. Anything else in the pin field (a branch, a tag,
  a short SHA) is WARN: branches move, tags move, short SHAs
  collide.
- Source host: when the record states the publisher's known
  host, the source URL host must match it. A mismatch is HIGH.
- License: a license file must exist and name a license on its
  first non-empty line. Missing is WARN.
- Record completeness: a missing field caps the gate at
  CONDITIONAL. The gate never guesses a publisher.

## What the operator verifies by hand

Record each check with a date and a one-line note in the
approval record. "Checked" without a note is not recorded.

1. Account age: when was the publisher's account created, and
   does it predate the skill by a plausible span? A days-old
   account publishing a polished skill is a flag, not a
   verdict.
2. Commit history: does the repo show real history (multiple
   commits over time, messages that match the changes), or one
   giant first commit? A single-commit repo is WARN.
3. Star history: did stars arrive gradually, or all at once?
   A vertical star jump with no corresponding release is a
   flag. The operator checks the star history graph, not the
   count.
4. README consistency: does the README describe the same
   skill as SKILL.md, with the same name, same commands, and
   same stated limits? A README that promises more than the
   skill does is a claims item for Gate 3.
5. Contact reality: is there a real contact path (profile,
   issue tracker with responses), or a dead address? Fake
   contact addresses appeared in the November 2026 re-scan.
6. Fork honesty: is this a fork presented as original work?
   The record states the upstream when the repo is a fork.

## What provenance never proves

A real account, a long history, and matching names prove
identity, not benevolence. A trusted publisher can ship a
flawed skill, and an account can change hands. Provenance
catches impersonation. Gates 1, 1b, 3, 4, and 5 catch the
rest. A skill from a publisher the operator has never heard
of, with no history to check, is CONDITIONAL until the hand
checks are done: the gate does not pass what it cannot see.
