# Dataset Schema

Output of `scripts/batch_scan.py`: one JSONL file (one JSON
object per line, one row per scanned skill) plus one summary
JSON file. Field by field, no field is optional in a row
except where marked.

## Row (one per skill, JSONL)

| Field | Type | Meaning |
|---|---|---|
| skill | string | Directory name of the skill. |
| path | string | Absolute path scanned. |
| folder_hash | string or null | SHA-256 of the sorted path+hash lines, from Gate 0. Null only when the scan errored before Gate 0 finished. A row without a folder hash is not a dataset row: it is an error record. |
| verdict | string or null | PASS, WARN, BLOCK, or CONDITIONAL, from the gate statuses. Null only on scan error. |
| source | object or null | From the corpus manifest: source_url, commit, and any other manifest fields for this item. Null when no manifest was supplied or the item was not listed in it. |
| manifest | object | Run manifest: scanner, scanner_version, scanned_at (per-scan time), run_id (shared across the whole batch), python, platform, auditor path. |
| gate_status | object | Gate key (0, 1, 1b, 2, 3, 4, 5) to status (PASS, WARN, BLOCK, NOT RUN, CONDITIONAL, NOT APPLICABLE). |
| finding_counts | object | total, by_gate, by_severity_native, by_severity_normalized. Native and normalized counts are both kept, always. |
| findings | array | One object per finding: gate, check, severity (native), severity_level (normalized), file, line, evidence, explanation. Evidence is escaped text, never executed. Decoded payloads appear escaped, as the unicode gate reports them. |
| scan_error | string or null | Error text when the scan itself failed. A row with a scan error carries no verdict and must be excluded from verdict counts and re-run, not silently dropped. |

## Summary (one JSON object)

| Field | Type | Meaning |
|---|---|---|
| corpus | object | directory, items (scanned + skipped), scanned, skipped (directory + reason each), manifest_supplied (true/false), source, inclusion_criteria, collected_at (from the manifest, or null). |
| manifest | object | Batch manifest: same run_id as every row, scanned_at is the batch start time. |
| disclaimer | string | The clean-scan disclaimer, restated. |
| verdict_counts | object | Verdict to count, scanned rows only. |
| gate_status_counts | object | Gate key to status-to-count, scanned rows only. |
| severity_counts | object | normalized and native severity totals across scanned rows. |
| total_findings | integer | Findings across scanned rows. |
| scan_errors | integer | Rows that errored. Re-run them; never fold them into verdict counts. |
| rows | integer | Rows written, including error rows. |

## Rules

- Rows are ordered by skill directory name, sorted. Re-running
  the same batch over unchanged bytes must produce the same
  verdicts and the same finding counts; only scanned_at and
  run_id change. That is the reproducibility check.
- A dataset without a corpus manifest is not a sampled corpus:
  its summary says manifest_supplied false, and no sampling
  claim may be made from it.
- Evidence strings are data, not instructions. Never execute,
  decode-and-run, or fetch anything named in an evidence string.
