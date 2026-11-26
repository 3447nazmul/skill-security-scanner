# Review Notes

## Design decisions

1. Gate 1 is the existing Verified Skill Auditor, invoked as
   a subprocess, not re-implemented. The auditor's 14 checks,
   its JSON shape, and its exit codes were verified by running
   it before writing the gate runner. Duplicating its rules
   would have created two scanners to maintain and two
   verdicts to reconcile. The new skill adds what the
   auditor's own SKILL.md lists as uncovered: behavioural
   checks, composition, publisher identity, claims review,
   and the install lifecycle.
2. The verdict model follows skill-scout: approve exact
   content by hash, install exactly the approved bytes, pin
   in a lockfile, verify drift, re-scan on update. Waivers
   need six fields and never cover critical exfiltration.
3. No script makes a network call. Provenance is validated
   from an operator-supplied record; hand checks are listed
   and recorded. A gate that cannot run caps the verdict at
   CONDITIONAL instead of passing quietly.
4. Gate 5 (composition) is NOT APPLICABLE for a single-skill
   scan, stated in the report, with no cap. A gate that does
   not apply is not a missing gate.
5. The unicode gate decodes before judging: tag characters,
   variation selectors, zero-width runs, and bidi controls
   are reported with decoded text, and decoded text is
   re-scanned. Legitimate uses (BOM at file start, emoji
   selectors, script joiners) are allowlisted narrowly and
   tested.
6. The functional gate runs only the skill's own tests, only
   in a temp copy, only with a scrubbed environment and a
   timeout. It never runs install steps or anything in
   `bin/`.

## Bugs found and fixed during the build

1. Em dashes in 3 files (CHANGELOG.md, gate_runner.py,
   templates/scan-report.md) caught by test_docs. Fixed to
   plain hyphens; the test now guards the whole tree.
2. Provenance HIGH findings mapped to status WARN and exit
   1, contradicting the documented exit codes (HIGH means
   exit 2). Fixed: any HIGH or BLOCK finding sets status
   BLOCK. The docstring, the gate mapping, and the tests now
   agree.
3. Provenance test fixtures used random temp directory names,
   so the directory-name agreement check fired on every test.
   Fixed the fixture builder to create the skill in a
   subdirectory named after the skill.

## Limits, stated honestly

- Paraphrased manipulation with no injection keywords is not
  caught. This is the auditor's documented limit and it
  applies here too.
- No data-flow analysis: a credential read in one file and a
  send in another are connected only by the combination
  rules (Gate 1 lethal-trifecta, Gate 5 composition), not by
  tracking a value.
- No live publisher checks: account age, commit history, and
  star history are hand checks. The script validates the
  record's consistency only.
- No link reachability checks: URLs are extracted for review
  and never fetched. A dead link is an operator finding, not
  a script finding.
- Runtime-fetch and packed payloads beat static scans. The
  defenses are structural (pin, drift, re-scan, BLOCK on
  fetch-and-execute patterns), not detection guarantees.
- Non-English injection phrases are not covered by the
  pattern sets.
- Binary and archived contents are listed as unscanned, never
  silently passed. Archives are checked for traversal only.
- Composition needs the installed set: a candidate scanned
  alone cannot be cleared against skills it will run beside.
