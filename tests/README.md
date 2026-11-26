# Tests

Run from this directory:

```sh
python3 -m unittest discover -s tests
```

All tests use the standard library only. No network, no API
key. The gate tests invoke the real Verified Skill Auditor as
Gate 1 through its default sibling path
(`../skill-auditor/scripts/audit.py`); if the auditor is absent
from the machine, the gate tests that need it will fail loudly
rather than pass quietly, because a missing gate must never
look like a pass.

## Files

- `test_docs.py`: frontmatter, naming, size limits, text
  hygiene (no em or en dashes), and the expected file list.
- `test_scanner.py`: unicode detection, decoding, and the
  allowlists (BOM, emoji selectors, script joiners).
- `test_gates.py`: end-to-end verdicts on the three worked
  examples, plus the CONDITIONAL caps for a missing auditor
  and a missing provenance record.
- `test_provenance.py`: pins, name agreement, typosquat
  distance, host checks, and record completeness.
- `test_claims.py`: claim extraction, code-block skipping,
  and link-mismatch rows.
- `test_functional.py`: sandbox syntax checks, suite runs,
  stability, secret scrubbing, and symlink escapes.
- `test_install_gate.py`: manifest stability, approval
  binding, install, drift detection, expiry, and the audit
  log hash chain.
- `test_composition.py`: combined trifecta, duplicate names,
  and clean sets.
