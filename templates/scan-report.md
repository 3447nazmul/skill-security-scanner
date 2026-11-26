# Scan report: <skill name>

Verdict: **<PASS | WARN | BLOCK | CONDITIONAL>**
Folder hash: `<sha256>`
Scanned at: <ISO 8601>
Scanner: skill-security-scanner 0.1.0

## Gate 0: Inventory - <status>

Files scanned: <n>. Files skipped: <n, with reasons>.
Folder hash covers every file; any change voids the approval.

## Gate 1: Static scan - <status>

Auditor verdict: <PASS | WARN | FAIL>. Findings listed with
rule, severity, file, line, and evidence. A clean scan is not
proof of safety.

## Gate 1b: Unicode decode - <status>

Invisible characters found, decoded text shown escaped, and
whether the decoded text matched an injection pattern.

## Gate 2: Provenance - <status>

Name agreement, typosquat distance, pin format, source host,
license, and the operator's hand checks with dates.

## Gate 3: Claims and QC - <status>

Review list: every number, claim, and link with file and line,
each marked VERIFIED (with source) or UNVERIFIED.

## Gate 4: Functional tests - <status>

Syntax checks, suite result, stability across two runs, files
written during tests.

## Gate 5: Composition - <status>

Combination findings across the installed set, or NOT
APPLICABLE for a single-skill scan.

## Decision

<Install | Install with waivers | Do not install>, with the
waiver or override references attached.

Disclaimer: a clean scan is not proof of safety. Runtime-fetch
payloads and packed payloads can beat static scans. Pin the
install by hash, verify drift, and re-scan on update.
