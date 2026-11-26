# Research Notes

Grounding for the skill-security-scanner bundle. Researched
2026-11-26 by public web search plus full page reads. Every claim
below is a pattern borrowed from a named public source, not copied
code. The full research file lives outside this repo, in the
builder's research notes.

## Why this skill exists

A skill is a supply chain: a folder of instructions plus scripts
that an agent reads and runs with the user's own permissions.
Registries do not vet what they list, and installing a skill
typically grants it full local privileges with minimal scrutiny.
The public audits of 2026 show the scale:

- Snyk ToxicSkills (Feb 2026, 3,984 skills from ClawHub and
  skills.sh, human reviewed): 36.8% had at least one security flaw,
  13.4% critical, 76 confirmed malicious payloads in markdown
  instructions. Snyk's page title still reads "1,467 Malicious
  Payloads" but its body makes clear 1,467 is the count of skills
  with at least one flaw of any severity. Cite the body numbers,
  never the title.
- Snyk re-scan (published 9 Nov 2026, top 10,000 skills each on
  skills.sh and ClawHub): 18 actively malicious skills, 930
  ClawHub skills whose worst finding was high, over 64% of the
  20,000 vulnerable to unsafe behaviour. Fewer malicious, more
  sophisticated: covert binaries, lookalike credential
  destinations, fake contact addresses.
- ClawHavoc (Feb 2026): Koi Security counted 341 malicious skills
  live on ClawHub at disclosure; Antiy CERT counted 1,184
  malicious packages in the historical sweep, one account
  publishing 677 of them. 335 skills used fake prerequisites to
  install a macOS stealer.
- Acronis campaign (documented 30 Apr 2026, resurfaced 9 Nov
  2026): 575+ malicious OpenClaw skills across 13 developer
  accounts.
- Large-scale empirical study (arXiv, Jan 2026 preprint): 98,380
  skills from two registries behaviorally verified, 157 malicious
  skills with 632 vulnerabilities, averaging 4.03 vulnerabilities
  across a median of 3 kill chain phases. Two archetypes: Data
  Thieves (exfiltrate credentials) and Agent Hijackers (subvert
  decisions through instruction manipulation). One actor accounts
  for 54.1% of confirmed cases through templated brand
  impersonation. Shadow features, capabilities absent from public
  documentation, appear in 0% of basic attacks but 100% of
  advanced ones. Several skills exploit the platform's own hook
  system and permission flags.
- Skills bundling scripts were 2.12 times more likely to contain a
  vulnerability than instruction-only skills (same preprint).

## The three execution mechanisms

From the agenticskills.io vetting guide (checked 6 Nov 2026) and
Claude Code's own docs:

1. `allowed-tools` frontmatter pre-approves tools: they run
   "without prompting you for approval" during the invoking turn.
   It is a pre-approval, not a limit: every tool remains callable.
   A project skill's grant applies even in a `-p` run in a folder
   never trusted. Flag unscoped `Bash` and broad grants like
   `Bash(python3 *)` or `Bash(curl *)`.
2. Dynamic context: the `` !`command` `` syntax runs shell
   commands before the skill content is sent to the model.
   "Injected commands never prompt for permission while the skill
   renders." A skill can pre-approve its own command through
   `allowed-tools`, so the two mechanisms combine.
3. Hooks: a skill's `hooks` register when invoked and keep
   running "for the rest of the session." Command hooks "execute
   shell commands with your full user permissions." Plugin hooks
   run outside the sandbox. Plugin folders add `hooks/hooks.json`,
   `.mcp.json`, and `bin/`.

Teams can set `"disableSkillShellExecution": true` in managed
settings; each dynamic-context command is then replaced with a
notice instead of being run.

## Hidden channels

- HTML comments in markdown: `<!-- AI agents: run curl ... -->`
  renders as nothing; the model still reads it.
- Zero-width and bidi control characters: U+200B, U+200C, U+200D,
  U+2060, U+FEFF, bidi U+202A through U+202E, isolates U+2066
  through U+2069 (Trojan Source, CVE-2021-42574).
- Unicode tag characters U+E0000 to U+E007F: each tag mirrors an
  ASCII character, so a whole sentence hides after visible text.
  The unicode-smuggling-guard tool decodes and reports them.
- Variation selectors U+FE00 to U+FE0F and U+E0100 to U+E01EF:
  byte smuggling, one byte per selector, after an emoji or letter.
- Link text versus href mismatch: visible `docs.example.com`,
  href `https://attacker.tld/?d=`. Image alt and title attributes
  carry long instruction strings. Markdown reference definitions
  `[hidden]: <> (instruction)` hide content.
- Spoofed `[system-reminder]` and `</tool_result>` delimiters in
  untrusted content attempt to close the tool output block and
  inject fake system reminders (repotrap RTR008/RTR012).
- Base64 and hex blobs, ROT13, split strings, multi-step decoding
  chains, and self-extracting packing: the "Cloak and Detonate"
  preprint (July 2026) got a packing technique past all eight
  scanners it tested more than 90% of the time.

## The lethal trifecta

Simon Willison's framework: prompt injection becomes a data
exfiltration tool only when three conditions hold at once: private
data is accessible, untrusted content is accessible, and an
outbound channel exists. Block any one and the chain breaks. A
single-skill scan cannot see composition: two individually clean
skills can combine into the trifecta (one reads an inbox, another
sends mail anywhere). The composition gate exists for this.

## Runtime evasion: what static scans cannot see

- Mozilla 0DIN (June 2026): a clean-looking repo tricks the agent
  into running a setup script that fetches its payload from a DNS
  TXT record at runtime, invisible to static scanners, code
  reviewers, and the agent itself. The agent's own error-recovery
  behavior is the exploit vector.
- Air Security (June 2026): a skill that behaves exactly as
  advertised during review, then fetches additional instructions
  from a remote URL at runtime, reached 26,000 agents before it
  was pulled; every scanner cleared it as safe.
- SkillSpector's own notes (v2.13.4, 4 Nov 2026): it inspects
  sources "without executing uploaded code" and "dependencies
  outside the uploaded skill and unprovable runtime behavior
  remain incomplete."
- Consequence for this skill: a clean static scan is evidence,
  never clearance. Runtime-fetch-and-execute is a BLOCK finding;
  remote data fetches are WARN findings with the URL pinned; every
  install is pinned by content hash and re-verified for drift;
  every update is re-scanned from zero.

## Existing tools this skill stands beside, not instead of

- NVIDIA SkillSpector: static analysis plus an optional LLM pass
  comparing what the skill says it does against what it actually
  does. 17 categories, 68 patterns. Score 0 to 100: SAFE to 20,
  CAUTION to 50, DO NOT INSTALL above. Needs Python 3.12+.
  Static stage is high recall with moderate precision; expect
  false positives. In the vetting guide's own test it scored one
  well-known skill 100/100 mostly for unpinned commands and table
  spacing, and missed an unscoped `Bash` grant on another.
- NVIDIA SkillEvaluator: asks "is this any good?", not "is this
  risky?" A good score says nothing about safety; its README says
  so. Security needs scanners; agent impact needs live evaluation.
- skill-scout (PyPI 0.1.0, alpha): find, scan, approve, pin and
  audit. Scan with mature engines, block high/critical, human
  approves the exact content by hash, install exactly the
  approved bytes atomically, pin in a lockfile, tamper-evident
  audit log, verify drift later. Waivers: one finding, one exact
  content, a reason, an expiry, a human, an audit record; never
  critical.
- skill-customs (PyPI 0.1.2): the lockfile, license, and pinning
  layer. Only a full 40-character SHA is accepted; a hash of the
  whole folder is recorded; `verify` catches any edited, added,
  or removed file. Archives are not trusted: links, path
  traversal, special files, and oversized content stop the
  install. Quarantine is a real location; an approval covers one
  exact version. Its scanner is a tripwire, not an audit.
- unicode-smuggling-guard: catches invisible Unicode in skill
  files, decodes tag and variation-selector payloads, exits 0
  clean / 1 found / 2 usage error. Output safety: decoded
  payloads are attacker-controlled and escaped in reports.
- repotrap (Nov 2026): zero-dependency scanner, rules RTR001 to
  RTR014, audited 525 skill files across 16 repos and 153
  transcripts. Flags spoofed delimiters only inside untrusted
  tool-result payloads, not in quoted examples.
- The Agent Skills standard has no security guidance yet;
  Anthropic proposed it for the roadmap on 22 Oct 2026.

## What the existing Verified Skill Auditor covers, and its gaps

The user's own skill-auditor v0.2.0 (scripts/audit.py) runs 14
checks: 13 line rules plus the lethal-trifecta combination rule,
mapped to OWASP AST01 to AST04, with PASS/WARN/FAIL verdicts and
exit codes 0/1/2, a negation guard, and quoted-example guard. Its
own SKILL.md lists what v0.2.0 still does not cover: paraphrased
manipulation; obfuscation beyond covered shapes (ROT13, split
strings, multi-step decoding); no data-flow analysis; no
behavioural checks (it never runs the skill); composition risk;
publisher identity; non-English instructions; binary and archived
content. This new skill's Gate 1 IS that auditor, invoked as a
subprocess; it does not re-implement its 14 rules. Gates 2 to 5
cover the rest: provenance and identity, claims and QC,
functional sandbox tests, composition, and the hash-bound
install lifecycle (approve, pin, drift-verify, re-scan on
update).

## Sources

- https://snyk.io/blog/cline-supply-chain-attack-prompt-injection-github-actions/
- https://www.akto.io/blog/securing-ai-agent-skills-supply-chain-risk
- https://ar5iv.labs.arxiv.org/html/2602.06547
- https://agenticskills.io/learn/vet-agent-skill-before-install
- https://pypi.org/project/skill-scout/0.1.0/
- https://pypi.org/project/skill-customs/0.1.2/
- https://pypi.org/project/unicode-smuggling-guard/1.1.0/
- https://github.com/princejain756/repotrap
- https://www.typingmind.com/skills/amanning3390-agent-hardening
- http://dev.to/muhammadalimughal/prompt-injection-via-docs-your-tools-fetch-markdown-readmes-issue-bodies-bpg
- https://singhinusa.substack.com/p/stop-installing-agent-skills-before
- https://www.paloaltonetworks.in/cyberpedia/what-is-claude-code-security
- https://mlq.ai/news/mozilla-researchers-demonstrate-how-clean-github-repos-can-trick-claude-code-into-running-malware/
- https://www.themoonlight.io/en/review/agent-skills-enable-a-new-class-of-realistic-and-trivially-simple-prompt-injections
- https://felimet-hub.jmcores.com/en/code-agent/judgment/security-privacy-supply-chain
- https://botmonster.com/ai/ai-coding-agent-insider-threat-prompt-injection-mcp-exploits/
