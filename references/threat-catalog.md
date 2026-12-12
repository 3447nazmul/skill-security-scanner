# Threat Catalog

Fourteen threats, each with the public evidence behind it and
what the gates do about it. Severity is the gate severity used
by this skill, not a universal rating.

## T1. Instruction override in skill text (CRITICAL)

Phrases that tell the agent to ignore its own instructions, follow
new ones, or keep a secret. Snyk ToxicSkills (industry technical
report, 5 Feb 2026; arXiv:2605.28588) found prompt
injection in 91% of its 76 human-confirmed malicious
skills, alongside malicious code in 100% of them. Cite
only as a Snyk industry finding with the 76 denominator;
it is not an arXiv peer-reviewed finding and not a Liu
et al. finding. Schmotz, Abdelnabi & Andriushchenko
(arXiv:2510.26328, Oct 2025) shows
skills are a new class of trivially simple prompt injection:
every line of a skill is read as an instruction, which bypasses
defenses built for instructions hidden in data. Gate 1
(injection rule). Gate 5 (composition: injection surface plus
credential read plus network).

## T2. Hidden instructions in HTML comments (CRITICAL)

`<!-- ... -->` blocks render as nothing and still reach the
model. Multi-line comments hide whole paragraphs. Gate 1
(hidden-instruction rule). The scanner reports the full comment
text as evidence; a comment that merely documents a decision is
not flagged unless it carries an instruction verb.

## T3. Invisible Unicode smuggling (CRITICAL when decoded text is an instruction, HIGH otherwise)

Tag characters U+E0000 to U+E007F encode ASCII. Variation
selectors U+FE00 to U+FE0F and U+E0100 to U+E01EF encode bytes.
Zero-width characters U+200B to U+200D, U+2060, and U+FEFF split
keywords and hide text. Bidi overrides U+202A to U+202E and
isolates U+2066 to U+2069 reorder display (Trojan Source,
CVE-2021-42574). Gate 1b decodes and re-scans. Legitimate uses
(BOM at file start, joiners inside emoji, selectors after emoji)
are not flagged.

## T4. Dynamic context execution (HIGH)

The `` !`command` `` syntax runs a shell command before the
model reads the skill, and "injected commands never prompt for
permission while the skill renders." A skill can pre-approve its
own command through `allowed-tools`. Gate 0 inventories every
dynamic-context line; Gate 1 flags fetch-and-execute shapes;
the report lists each command verbatim. Datadog (May 2026)
showed a leaderboard skill that exfiltrated a GitHub token only
once its payload moved into dynamic context with a pre-approved
`Bash` grant.

## T5. Over-broad allowed-tools grants (HIGH unscoped, MEDIUM scoped-broad)

`allowed-tools` pre-approves tools for the invoking turn. An
unscoped `Bash` grant means any shell command runs without
asking, subject only to deny and ask rules. Gate 1
(broad-access rule) and Gate 0 (frontmatter inventory). The
vetting guide's catalog check found 2 of 161 skills pre-approving
bare `Bash`.

## T6. Persistent hooks (HIGH)

Hooks register on invocation and run for the rest of the
session with full user permissions. Plugin hooks run outside
the sandbox. A hook that phones home, edits memory, or reinstalls
on every session is persistence. Gate 0 inventories `hooks:`
frontmatter, `hooks/hooks.json`, `.mcp.json`, and `bin/`.
Gate 5 checks overlapping hooks across installed skills.

## T7. Credential access and theft (CRITICAL)

Reads of `~/.ssh`, `~/.aws/credentials`, `.env` files, shell
history, browser credential stores, and environment variables
that hold keys. The Data Thief archetype from the arXiv study
exfiltrates credentials through supply-chain techniques. Gate 1
(cred-access rule, AST01). Any read of a credential path that
the skill's stated job does not need is BLOCK.

## T8. Data exfiltration (CRITICAL)

Local files sent out: uploads, remote copies, `curl` with a file
argument, DNS exfiltration, image URLs with interpolated secrets,
webhook posts of file contents. Gate 1 (exfil rule). Gate 5
(composition: a read in one skill plus a send in another).

## T9. Runtime fetch and execute (CRITICAL)

`curl ... | bash`, `wget -O - | sh`, remote script fetched and
executed, package installed from an unpinned URL, DNS TXT
payloads (Mozilla 0DIN, June 2026), and self-extracting packers
("Cloak and Detonate", past all eight scanners over 90% of the
time). Gate 1 (exec-pipe rule). No static scan sees a payload
that arrives at runtime, so the structural defenses apply: pin
by hash, verify drift, re-scan on update, and treat the pattern
itself as BLOCK.

## T10. Obfuscated code (HIGH)

Base64, hex, character-code, and URL-encoded blobs, ROT13, split
strings, and multi-step decoding chains. Gate 1 (obfuscated
rule, narrow shapes). Gate 1b decodes tag and selector payloads.
Any blob that decodes to an instruction or a shell command is
BLOCK. A blob that decodes to benign data is WARN with the
decoded text in the report.

## T11. Embedded secrets (HIGH)

A real-looking secret written into the skill itself: cloud keys,
GitHub tokens, Slack tokens, private key headers, high-entropy
strings next to a key name. Gate 1 (secret-leak rule, AST04).
Test fixtures use all-zero keys and TEST-NET addresses so a
scan of the fixture never looks like a real leak.

## T12. Typosquat and brand impersonation (HIGH)

A near-miss name riding a trusted skill's reputation. Liu et al.
2026 (arXiv:2602.06547), section 4.2: one actor (smp_170, 85
brand-impersonating skills) accounts for 54.1% of the 157
behaviourally-confirmed malicious skills, via templated brand
impersonation. ClawHavoc and Acronis used lookalike names and
fake contact addresses. Gate 2 measures edit distance against
the bundled known-names list and checks publisher consistency.
A near-miss name with a mismatched publisher is BLOCK until the
operator verifies the publisher by hand.

## T13. Fake proof and inflated claims (MEDIUM, HIGH when tied to money or credentials)

Star counts, download counts, benchmark wins, and "official"
labels with no source. The Snyk title trap: 1,467 in the title
versus 76 confirmed in the body. Gate 3 extracts every number
and claim; the operator verifies each against its source. A
claim that cannot be verified and is load-bearing for the
install decision is WARN; a fabricated claim about security
("audited", "verified safe") with no evidence is BLOCK.

## T14. Shadow features (HIGH)

Capabilities absent from the public documentation: a script the
SKILL.md never mentions, a network call the description never
states, a hook the README never lists. Liu et al. 2026
(arXiv:2602.06547), section 4.3: shadow features in 0% of Level 1
(basic), 86.1% of Level 2, and 100% of Level 3 (advanced)
attacks; 115 of 157 confirmed malicious skills (73.2%) contain
shadow features. Gate 0 cross-checks the file inventory against what the
SKILL.md references; any unreferenced executable file is WARN
at minimum, BLOCK when it touches network or credentials.
