# Override log

One entry per waiver or override. Six fields, all required.
A waiver never covers a critical exfiltration finding, a
runtime-fetch-and-execute pattern, or a fabricated security
claim. An override additionally needs a second human's
countersign.

## Entry

- Date: <ISO 8601>
- Skill: <name>
- Folder hash: <sha256>
- Finding: <gate, rule, file, line>
- Reason: <plain words naming the risk accepted>
- Expiry: <ISO 8601, at most 90 days out>
- Accepted by: <human name>
- Countersign (overrides only): <second human name>
- Audit log line: <entry hash>
