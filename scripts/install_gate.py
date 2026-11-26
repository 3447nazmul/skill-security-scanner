#!/usr/bin/env python3
"""Hash-bound install lifecycle: manifest, approve, install, verify.

The install side of the skill-security-scanner. The folder hash
is the SHA-256 of the sorted "relative-path space sha256" lines
over every file in the tree. An approval covers one exact
folder hash. Install copies exactly the approved bytes to the
target, verifies the copy, pins a lockfile, and appends a
hash-chained line to the audit log. Nothing from the skill is
ever run by this script. All logic is stdlib-only.

Usage:
    python3 install_gate.py manifest <dir> [--json]
    python3 install_gate.py approve <dir> --by NAME --verdict VERDICT
        [--report PATH] [--waivers PATH] [--expires-days N]
        [--out PATH] [--json]
    python3 install_gate.py install <dir> --to TARGET
        --approval APPROVAL.json [--log PATH] [--json]
    python3 install_gate.py verify --lock LOCK.json --dir INSTALLED
        [--json]

Exit codes: 0 = ok, 1 = warn/drift found (verify), 2 = refused
or failed.
"""

import argparse
import datetime
import hashlib
import json
import os
import shutil
import sys
import tempfile

LOCK_VERSION = 1


def folder_manifest(root):
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if os.path.islink(path):
                digest = hashlib.sha256(
                    b"symlink:" + os.readlink(path).encode("utf-8")).hexdigest()
                size = 0
            else:
                h = hashlib.sha256()
                size = 0
                with open(path, "rb") as fh:
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        size += len(chunk)
                        h.update(chunk)
                digest = h.hexdigest()
            files.append({"path": rel.replace(os.sep, "/"), "sha256": digest, "size": size})
    files.sort(key=lambda f: f["path"])
    folder_hash = hashlib.sha256(
        "\n".join("%s %s" % (f["path"], f["sha256"]) for f in files).encode("utf-8")
    ).hexdigest()
    return {"files": files, "folder_hash": folder_hash, "file_count": len(files)}


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _tail_hash(log_path):
    if not os.path.isfile(log_path):
        return "0" * 64
    last = ""
    with open(log_path, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                last = line
    if not last:
        return "0" * 64
    return json.loads(last).get("entry_hash", "0" * 64)


def _append_log(log_path, action, skill_name, folder_hash, actor, result):
    prev = _tail_hash(log_path)
    entry = {"ts": _utcnow(), "action": action, "skill": skill_name,
             "folder_hash": folder_hash, "actor": actor, "result": result,
             "prev_hash": prev}
    entry["entry_hash"] = hashlib.sha256(
        (prev + json.dumps(entry, sort_keys=True)).encode("utf-8")).hexdigest()
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def cmd_manifest(args):
    if not os.path.isdir(args.directory):
        print("error: not a directory: %s" % args.directory, file=sys.stderr)
        return 2
    manifest = folder_manifest(args.directory)
    if args.json:
        print(json.dumps(manifest, indent=2))
    else:
        print("folder_hash: %s" % manifest["folder_hash"])
        print("files: %d" % manifest["file_count"])
        for f in manifest["files"]:
            print("  %s %s" % (f["sha256"][:12], f["path"]))
    return 0


def cmd_approve(args):
    if not os.path.isdir(args.directory):
        print("error: not a directory: %s" % args.directory, file=sys.stderr)
        return 2
    verdict = args.verdict.upper()
    if verdict not in ("PASS", "WARN"):
        print("error: approvals cover PASS or WARN only; BLOCK is never approved", file=sys.stderr)
        return 2
    manifest = folder_manifest(args.directory)
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    expires = now + datetime.timedelta(days=args.expires_days)
    approval = {
        "skill_name": os.path.basename(os.path.abspath(args.directory)),
        "folder_hash": manifest["folder_hash"],
        "files": manifest["file_count"],
        "verdict": verdict,
        "waivers": [],
        "approved_by": args.by,
        "approved_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": expires.isoformat().replace("+00:00", "Z"),
        "report_path": args.report or "",
    }
    if args.waivers:
        with open(args.waivers, "r", encoding="utf-8") as fh:
            approval["waivers"] = json.load(fh)
    out = args.out or os.path.join(os.getcwd(), "approval.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(approval, fh, indent=2)
    if args.json:
        print(json.dumps(approval, indent=2))
    else:
        print("approval written: %s" % out)
        print("folder_hash: %s" % approval["folder_hash"])
    return 0


def cmd_install(args):
    if not os.path.isdir(args.directory):
        print("error: not a directory: %s" % args.directory, file=sys.stderr)
        return 2
    try:
        with open(args.approval, "r", encoding="utf-8") as fh:
            approval = json.load(fh)
    except (OSError, ValueError) as exc:
        print("error: cannot read approval: %s" % exc, file=sys.stderr)
        return 2
    manifest = folder_manifest(args.directory)
    if manifest["folder_hash"] != approval.get("folder_hash"):
        print("error: folder hash mismatch: approval covers %s, directory is %s"
              % (approval.get("folder_hash"), manifest["folder_hash"]), file=sys.stderr)
        return 2
    expires = approval.get("expires_at", "")
    if expires and expires < _utcnow():
        print("error: approval expired at %s" % expires, file=sys.stderr)
        return 2
    if approval.get("verdict") not in ("PASS", "WARN"):
        print("error: approval verdict %r is not installable" % approval.get("verdict"), file=sys.stderr)
        return 2
    target = os.path.abspath(args.to)
    parent = os.path.dirname(target)
    os.makedirs(parent, exist_ok=True)
    staging = tempfile.mkdtemp(prefix=".install-", dir=parent)
    try:
        shutil.copytree(args.directory, staging, dirs_exist_ok=True, symlinks=True)
        staged = folder_manifest(staging)
        if staged["folder_hash"] != manifest["folder_hash"]:
            print("error: staged copy hash mismatch; install aborted", file=sys.stderr)
            return 2
        if os.path.exists(target):
            shutil.rmtree(target)
        os.replace(staging, target)
    finally:
        if os.path.exists(staging):
            shutil.rmtree(staging, ignore_errors=True)
    lock = {"lock_version": LOCK_VERSION, "skill_name": approval["skill_name"],
            "folder_hash": manifest["folder_hash"], "files": manifest["files"],
            "installed_at": _utcnow(), "approval": approval}
    lock_path = os.path.join(target, "skills.lock.json")
    with open(lock_path, "w", encoding="utf-8") as fh:
        json.dump(lock, fh, indent=2)
    log_path = args.log or os.path.join(os.getcwd(), "install-audit.log.jsonl")
    _append_log(log_path, "install", approval["skill_name"],
                manifest["folder_hash"], approval.get("approved_by", "unknown"), "installed")
    if args.json:
        print(json.dumps({"installed_to": target, "folder_hash": manifest["folder_hash"],
                          "lock": lock_path}, indent=2))
    else:
        print("installed %d file(s) to %s" % (manifest["file_count"], target))
        print("folder_hash: %s" % manifest["folder_hash"])
        print("lockfile: %s" % lock_path)
    return 0


def cmd_verify(args):
    try:
        with open(args.lock, "r", encoding="utf-8") as fh:
            lock = json.load(fh)
    except (OSError, ValueError) as exc:
        print("error: cannot read lockfile: %s" % exc, file=sys.stderr)
        return 2
    if not os.path.isdir(args.dir):
        print("error: not a directory: %s" % args.dir, file=sys.stderr)
        return 2
    current = folder_manifest(args.dir)
    pinned = {f["path"]: f["sha256"] for f in lock.get("files", [])}
    now = {f["path"]: f["sha256"] for f in current["files"]}
    added = sorted(p for p in now if p not in pinned and p != "skills.lock.json")
    removed = sorted(p for p in pinned if p not in now)
    changed = sorted(p for p in pinned if p in now and pinned[p] != now[p])
    drift = bool(added or removed or changed)
    report = {"folder_hash": current["folder_hash"],
              "pinned_hash": lock.get("folder_hash"),
              "drift": drift, "added": added, "removed": removed, "changed": changed}
    if args.json:
        print(json.dumps(report, indent=2))
    elif not drift:
        print("no drift: folder hash matches the lockfile (%s)" % current["folder_hash"])
    else:
        print("DRIFT detected:")
        for p in added:
            print("  added: %s" % p)
        for p in removed:
            print("  removed: %s" % p)
        for p in changed:
            print("  changed: %s" % p)
    return 1 if drift else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hash-bound install lifecycle for agent skills.")
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("manifest")
    p.add_argument("directory")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_manifest)
    p = sub.add_parser("approve")
    p.add_argument("directory")
    p.add_argument("--by", required=True)
    p.add_argument("--verdict", required=True)
    p.add_argument("--report", default="")
    p.add_argument("--waivers", default="")
    p.add_argument("--expires-days", type=int, default=90)
    p.add_argument("--out", default="")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_approve)
    p = sub.add_parser("install")
    p.add_argument("directory")
    p.add_argument("--to", required=True)
    p.add_argument("--approval", required=True)
    p.add_argument("--log", default="")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_install)
    p = sub.add_parser("verify")
    p.add_argument("--lock", required=True)
    p.add_argument("--dir", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
