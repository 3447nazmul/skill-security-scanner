# Known Scanners

A survey of the public tools this skill stands beside. None of
them is this skill. Each answers a different question, and the
gate uses them where they fit. Versions and findings are as
checked 2026-11-26; re-check before citing a version number.

## NVIDIA SkillSpector: "is this risky?"

Static analysis plus an optional LLM pass that compares what
the skill says it does against what it actually does. 17
categories, 68 patterns. Score 0 to 100: SAFE to 20, CAUTION
to 50, DO NOT INSTALL above. Needs Python 3.12+. Its own notes
(v2.13.4, 4 Nov 2026) state it inspects sources "without
executing uploaded code" and that "dependencies outside the
uploaded skill and unprovable runtime behavior remain
incomplete." In an independent test it scored one well-known
skill 100/100 mostly for unpinned commands and table spacing,
and missed an unscoped `Bash` grant on another. Use it as a
second opinion on Gate 1. Its exit code treats SAFE and
CAUTION the same by default; a CI gate needs
`--fail-on-findings` and `--fail-on-incomplete`.

## NVIDIA SkillEvaluator: "is this any good?"

A quality check that needs no API key, then an optional live
comparison of runs with and without the skill. A good score
says nothing about safety, and its README says so: "Security
needs scanners; agent impact needs live evaluation." Use it
for Gate 3's quality questions, never as a safety verdict.

## skill-scout (PyPI 0.1.0, alpha): the lifecycle model

Find, scan, approve, pin, and audit. Scan with mature engines,
block high and critical, never install on an engine failure, a
human approves the exact content by hash, install exactly the
approved bytes atomically, pin in a lockfile, keep a
tamper-evident audit log, verify drift later. Waivers: one
finding, one exact content, a reason, an expiry, a human, an
audit record; never critical. This skill's verdict policy and
audit log follow this model directly. skill-scout writes no
rules of its own; it merges engines. This skill's Gate 1
follows the same principle by invoking the existing auditor.

## skill-customs (PyPI 0.1.2): the pinning layer

The lockfile, license, and pinning layer for agent skills.
Only a full 40-character SHA is accepted; a hash of the whole
folder is recorded; `verify` catches any edited, added, or
removed file. Archives are not trusted: links, path traversal,
special files, and oversized content stop the install.
Quarantine is a real location; an approval covers one exact
version. Its scanner is a tripwire, not an audit: it reads
text for known signs in five languages, including text hidden
in base64 or hex, split over lines, or written with look-alike
letters. A block or review is a reason for a person to look;
a pass means only that no known sign was found. This skill's
Gate 0 and install lifecycle follow this model.

## unicode-smuggling-guard: the hidden-character specialist

Catches invisible Unicode in skill files and decodes tag and
variation-selector payloads. Exit 0 clean, 1 found, 2 usage
error. Output safety rule: decoded payloads are
attacker-controlled and escaped in reports. This skill's Gate
1b follows its categories (tag, variation-selector, bidi,
zero-width, control, invisible) and its allowlist for
legitimate uses. Where it is installed, run it as a second
opinion on Gate 1b.

## repotrap: the repo-open trap scanner

Zero-dependency scanner, rules RTR001 to RTR014, for Claude
Code, Codex CLI, skills, and GitHub issues. Audited 525 skill
files across 16 repos and 153 transcripts. It flags spoofed
`[system-reminder]` and `</tool_result>` delimiters only inside
untrusted tool-result payloads, not in quoted examples: the
same quoted-example guard this skill's Gate 1 inherits from the
auditor. Use it to scan issue and PR text before handing
untrusted content to an agent.

## The standard itself

The Agent Skills standard has no security guidance yet;
Anthropic proposed it for the roadmap on 22 Oct 2026, when the
standard moved to the Linux Foundation. Until guidance lands,
these checks are yours to run. That sentence is the reason
this skill exists.
