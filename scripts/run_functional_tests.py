#!/usr/bin/env python3
"""Run a skill's functional checks in a temp sandbox.

Gate 4 of the skill-security-scanner. The skill is copied to a
fresh temp directory, the environment is scrubbed of secrets,
HOME points at the temp dir, and each command runs with a
timeout and an output cap. Syntax checks run first; then the
skill's own unittest suite, twice, to catch flakiness. The
source tree is never modified and never executed in place.
A passing suite proves the skill works as its author tested
it; it never proves the skill is safe.

Usage:
    python3 run_functional_tests.py <skill-dir>
        [--timeout SECONDS] [--allow-host HOST] [--keep] [--json]

Exit codes: 0 = pass, 1 = warn (no suite, flaky, blocked
dependency, network-dependent), 2 = fail (syntax error or
suite failure), 3 = usage error.
"""

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile

SECRET_HINTS = ("TOKEN", "KEY", "SECRET", "PASSWORD", "CREDENTIAL")
OUTPUT_CAP = 1_000_000


def _snapshot(root):
    snap = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(dirnames)
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            try:
                with open(path, "rb") as fh:
                    snap[rel] = hashlib.sha256(fh.read()).hexdigest()
            except OSError:
                pass
    return snap


def _check_symlinks(root):
    escapes = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            if os.path.islink(path):
                target = os.path.realpath(path)
                if os.path.commonpath([target, os.path.realpath(root)]) != os.path.realpath(root):
                    escapes.append(os.path.relpath(path, root))
    return escapes


def _scrub_env():
    env = dict(os.environ)
    removed = []
    for key in list(env):
        if any(hint in key.upper() for hint in SECRET_HINTS):
            removed.append(key)
            del env[key]
    env["PATH"] = "/usr/bin:/bin"
    return env, removed


def _run(cmd, cwd, env, timeout):
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, env=env, timeout=timeout,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", start_new_session=True)
        out = proc.stdout or ""
        return {"command": " ".join(cmd), "exit": proc.returncode,
                "output": out[:OUTPUT_CAP], "truncated": len(out) > OUTPUT_CAP,
                "status": "ok" if proc.returncode == 0 else "failed"}
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        return {"command": " ".join(cmd), "exit": None,
                "output": out[:OUTPUT_CAP], "truncated": len(out) > OUTPUT_CAP,
                "status": "timeout"}


def run_checks(skill_dir, timeout, allow_host, keep):
    tmp = tempfile.mkdtemp(prefix="skill-sandbox-")
    report = {"sandbox": tmp, "kept": keep, "syntax": [], "suite": None,
              "written_files": [], "scrubbed_env_vars": [], "status": "PASS"}
    try:
        escapes = _check_symlinks(skill_dir)
        if escapes:
            report["status"] = "FAIL"
            report["error"] = "symlink escapes sandbox: %s" % ", ".join(escapes)
            return report
        shutil.copytree(skill_dir, tmp, dirs_exist_ok=True, symlinks=False)
        env, removed = _scrub_env()
        env["HOME"] = tmp
        report["scrubbed_env_vars"] = removed
        before = _snapshot(tmp)

        syntax_failed = False
        for dirpath, dirnames, filenames in os.walk(tmp):
            dirnames[:] = sorted(d for d in dirnames if d != ".git")
            for name in sorted(filenames):
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, tmp)
                if name.endswith(".py"):
                    res = _run([sys.executable, "-m", "py_compile", path], tmp, env, timeout)
                    entry = {"file": rel, "kind": "python", "status": res["status"], "exit": res["exit"]}
                    if res["status"] != "ok":
                        entry["output_head"] = res["output"][:2000]
                        syntax_failed = True
                    report["syntax"].append(entry)
                elif name.endswith(".js") and shutil.which("node"):
                    res = _run(["node", "--check", path], tmp, env, timeout)
                    entry = {"file": rel, "kind": "javascript", "status": res["status"], "exit": res["exit"]}
                    if res["status"] != "ok":
                        entry["output_head"] = res["output"][:2000]
                        syntax_failed = True
                    report["syntax"].append(entry)
                elif name.endswith((".sh", ".bash")):
                    res = _run(["bash", "-n", path], tmp, env, timeout)
                    entry = {"file": rel, "kind": "shell", "status": res["status"], "exit": res["exit"]}
                    if res["status"] != "ok":
                        entry["output_head"] = res["output"][:2000]
                        syntax_failed = True
                    report["syntax"].append(entry)

        tests_dir = os.path.join(tmp, "tests")
        has_suite = os.path.isdir(tests_dir) and any(
            f.startswith("test_") and f.endswith(".py")
            for f in os.listdir(tests_dir))
        if has_suite:
            attempts = []
            for _ in range(2):
                res = _run([sys.executable, "-m", "unittest", "discover", "-s", "tests"],
                           tmp, env, timeout)
                attempts.append(res)
            first, second = attempts
            blocked = "ModuleNotFoundError" in (first["output"] + second["output"])
            stable = (first["exit"] == second["exit"] and first["status"] == second["status"])
            if blocked and first["exit"] != 0:
                suite_status = "BLOCKED-DEPENDENCY"
            elif first["exit"] == 0 and stable:
                suite_status = "PASS"
            elif first["exit"] == 0 and not stable:
                suite_status = "FLAKY"
            else:
                suite_status = "FAIL"
            report["suite"] = {
                "ran": True, "stable": stable, "status": suite_status,
                "attempts": [
                    {"exit": a["exit"], "status": a["status"],
                     "output_head": a["output"][:2000]} for a in attempts],
            }
        else:
            report["suite"] = {"ran": False, "stable": None, "status": "NO-SUITE", "attempts": []}

        after = _snapshot(tmp)
        report["written_files"] = sorted(
            rel for rel, h in after.items()
            if rel not in before or before[rel] != h)

        if syntax_failed:
            report["status"] = "FAIL"
        elif report["suite"]["status"] in ("FAIL", "TIMEOUT"):
            report["status"] = "FAIL"
        elif report["suite"]["status"] in ("FLAKY", "NO-SUITE", "BLOCKED-DEPENDENCY"):
            report["status"] = "WARN"
        return report
    finally:
        if not keep:
            shutil.rmtree(tmp, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run a skill's functional checks in a sandbox.")
    ap.add_argument("directory")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--allow-host", action="append", default=[])
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.directory):
        print("error: not a directory: %s" % args.directory, file=sys.stderr)
        return 3
    report = run_checks(args.directory, args.timeout, args.allow_host, args.keep)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        print("Functional: %s" % report["status"])
        for entry in report["syntax"]:
            print("  [%s] %s (%s)" % (entry["status"], entry["file"], entry["kind"]))
        suite = report["suite"]
        print("  suite: %s (ran=%s, stable=%s)" % (suite["status"], suite["ran"], suite["stable"]))
        if report["written_files"]:
            print("  files written during tests: %s" % ", ".join(report["written_files"]))
    if report["status"] == "PASS":
        return 0
    if report["status"] == "WARN":
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
