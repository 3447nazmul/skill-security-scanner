# Install decision: <skill name>

- Scan verdict: <PASS | WARN | BLOCK | CONDITIONAL>
- Folder hash: <sha256>
- Approval: <path to approval record, or NONE>
- Waivers: <list, or NONE>
- Override: <path, or NONE>
- Decision: <INSTALL | INSTALL WITH WAIVERS | DO NOT INSTALL>
- Decided by: <human name>
- Date: <ISO 8601>
- Install target: <directory>
- Lockfile: <path to skills.lock.json after install>
- Drift check scheduled: <yes, with cadence | no, with reason>

A decision without an approval record is not a decision: the
install command refuses it. A decision for a BLOCK verdict
without an override record is refused the same way.
