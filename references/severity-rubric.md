# Severity Rubric

One scale for counting findings across gates. Every dataset row
carries BOTH the engine's native severity and the normalized
level, so no information is lost in the mapping.

## Levels

- **CRITICAL**: the finding, on its own, shows an active
  compromise path: a hidden instruction that runs, a decoded
  payload that matches an injection pattern, or credential
  material shipped in the bundle. Example: a tag-character
  payload that decodes to an instruction to exfiltrate data.
- **HIGH**: the finding shows a concrete attack step or a
  combination that completes one: an injection pattern in
  visible text, an unpinned remote fetch that is also
  executed, a symlink escaping the folder. Example: a
  hidden-instruction rule firing on a SKILL.md line.
- **MEDIUM**: the finding shows risk that needs a human
  decision: an unverified security claim, a link whose text
  differs from its href, a remote fetch with no execution, a
  shadow executable. Example: a claim of "verified secure"
  with no cited evidence.
- **LOW**: the finding is hygiene: a passing check restated, an
  informational note, a minor formatting finding with no
  security effect. LOW findings never block on their own.

## Mapping

| Native severity | Normalized level | Which engines emit it |
|---|---|---|
| CRITICAL | CRITICAL | Gate 1 (auditor), Gate 1b |
| HIGH | HIGH | Gate 1 (auditor), Gate 1b |
| MEDIUM | MEDIUM | Gate 1 (auditor) |
| LOW | LOW | Gate 1 (auditor) |
| BLOCK | HIGH | Gates 0, 2, 3, 4, 5 |
| FAIL | HIGH | Gate 1 verdict restated as a finding |
| WARN / WARNING | MEDIUM | Gates 0, 2, 3, 4, 5 |
| PASS / INFO | LOW | Informational restatements |

Unknown native values map to MEDIUM. The mapping function
reports whether a value was known, so unmapped values are
visible in tests instead of silently accepted.

## The coarse-engine limitation, stated plainly

Gates 0, 2, 3, 4, and 5 emit only BLOCK or WARN. Their
normalized levels (HIGH and MEDIUM) are therefore coarse: a
BLOCK from Gate 0 can be a shipped credential file (truly
critical) or a failed syntax check (serious, not critical).
The dataset keeps the native value and the gate and check
names beside every normalized level, and METHODS.md states
this limitation. Never report a normalized count without
naming the gate mix behind it.

## The block bar

A finding blocks an install when its gate status is BLOCK or
its native severity is CRITICAL, per references/verdict-policy.md.
The normalized level alone never decides an install: the
verdict computation reads gate statuses, not this rubric.
