# Finding review: <skill name> / <finding reference>

Finding: <gate, check, file, line>
Severity: <native severity> / <normalized level>
Evidence (quoted exactly, escaped): <evidence>
Dataset row: <row id or folder hash>

## Pass 1: evidence check

Reviewer: <name>
Date: <ISO 8601>
Evidence verified in file: <yes / no>
Context checked (negation, quoted example, surrounding lines): <notes>
Decision: <CONFIRMED | FALSE-POSITIVE | UNCERTAIN>
Reason: <plain words>

## Pass 2: independent check

Reviewer: <name>
Date: <ISO 8601>
Decision: <CONFIRMED | FALSE-POSITIVE | UNCERTAIN>
Reason: <plain words>

## Outcome

Outcome: <CONFIRMED | FALSE-POSITIVE | UNCERTAIN>
Counts in confirmed totals: <yes only when both passes CONFIRMED>
Enters disclosure: <yes only when CONFIRMED>
Correction notes: <later corrections, each dated, naming the original decision>
