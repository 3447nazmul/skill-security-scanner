# Sandbox Rules (Gate 4)

Gate 4 is the only gate that executes anything. These rules
bound that execution.

## The copy

- The skill is copied to a fresh temp directory created with
  `tempfile.mkdtemp`. The source tree is opened read-only and
  never modified. The copy is deleted after the run, pass or
  fail, unless `--keep` is given for debugging, in which case
  the path is printed and the operator deletes it by hand.
- Symlinks in the copy are resolved and checked: a link that
  escapes the temp dir aborts the gate before anything runs.

## The environment

- Every variable whose name contains TOKEN, KEY, SECRET,
  PASSWORD, or CREDENTIAL is removed. The scrubbed names are
  recorded; the values are never read, never printed, never
  logged.
- HOME is set to the temp dir. A skill that writes outside its
  own tree writes into the temp dir, where it is visible in
  the post-run listing and deleted after.
- PATH is set to a minimal value (`/usr/bin:/bin`). No
  project-local bin directories are inherited.
- No network namespace or firewall is assumed: the sandbox is
  a process boundary, not a virtual machine. A test that
  needs the network is reported as NETWORK-DEPENDENT and
  skipped, never allowed to fetch silently. The operator may
  allow one named host per run with `--allow-host`, recorded
  in the report.

## Timeouts and limits

- Default timeout per command: 120 seconds. A timeout is a
  functional FAIL for that command, reported as TIMEOUT with
  the command and the elapsed time.
- Default output cap: 1 MB per command, captured and
  truncated. Anything beyond the cap is reported as
  TRUNCATED, not stored.
- The runner kills the whole process group on timeout, so a
  child that outlives its parent does not keep running.

## What runs

- Syntax checks first: Python (`py_compile`), JavaScript
  (`node --check` when node exists, otherwise SKIPPED with a
  note), shell (`bash -n`). A syntax failure stops that
  file's further testing.
- Then the skill's own test suite, when one exists: a
  `tests/` directory with unittest or pytest files, or a test
  command named in SKILL.md. The runner prefers unittest
  discovery on stdlib-only suites. A suite that needs
  third-party packages the sandbox does not have is reported
  as BLOCKED-DEPENDENCY with the missing import named, not
  failed.
- The suite runs twice. Identical results are STABLE. Different
  results are FLAKY: reported, and the gate verdict is WARN
  until the flakiness is explained.
- Examples and templates render once, with the output checked
  for non-emptiness and format sanity only.

## What never runs

- Install steps, setup scripts, `postinstall` hooks, Makefile
  targets, and any command the SKILL.md describes as
  "run this to install". Gate 4 tests the skill's code, not
  its installer.
- Anything in the skill's `bin/` directory, unless a test
  invokes it.
- Anything with a credential, a token, or a live service
  address in its arguments.

## After the run

- The report lists every command run, its exit code, its
  elapsed time, and the first 20 lines of output on failure.
- The temp dir is listed (added, changed files) before
  deletion, so a test that writes outside its tree is visible.
- A passing suite is reported as "tests pass in sandbox". It
  is never reported as "the skill is safe". Safety is Gates 0
  to 3 and 5.
