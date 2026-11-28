# Finding Review Protocol

Every BLOCK verdict finding and every CRITICAL finding goes
through two passes before it counts in any confirmed total or
any public mention. WARN and lower findings are counted as
scanner output and are labeled as such; they skip this
protocol unless the operator promotes one for review.

## Pass 1: evidence check

The reviewer reads the finding's evidence in full: the file,
the line, the surrounding lines, and the gate's explanation.
The reviewer opens the skill's own text and checks three
things: the evidence is really in the file at that line, the
check's reading of it is correct, and no surrounding context
(negation, quoted example, documentation of the danger itself)
changes the meaning. The auditor's quoted-example guard and
negation guard are checked by hand here, not assumed.

Decision, one of: CONFIRMED (the evidence shows the problem),
FALSE-POSITIVE (the evidence does not show it, with the reason
stated), UNCERTAIN (the evidence is ambiguous or the reviewer
cannot tell without running the skill, which the reviewer must
not do outside the Gate 4 sandbox).

## Pass 2: independent check

A second reviewer repeats Pass 1 from the finding record
alone, without seeing the first reviewer's decision. For this
project the second reviewer is the human author: the evidence
is shown in plain words, and the human confirms or rejects.
Pass 2 may not be done by re-running the same script and
reading the same output: it is a fresh reading of the evidence.

## Outcomes

- Both passes CONFIRMED: the finding counts in confirmed
  totals and may enter disclosure.
- Any pass FALSE-POSITIVE: the finding is excluded from
  confirmed totals, kept in the raw dataset, and listed as a
  false positive with the reason. Scanner output is never
  edited to hide it.
- Any pass UNCERTAIN, or the two passes disagree: the finding
  is UNCERTAIN. It is listed separately, never folded into
  confirmed totals, never published as confirmed.
- The review record (templates/finding-review.md) is kept
  with the dataset: finding reference, both decisions with
  dates and names, and the evidence quoted.

## Rules

- Reviewers never edit a finding's evidence to make it read
  worse or better. Quote it exactly, escaped.
- A finding is never confirmed from its severity label alone.
  The label is a claim; the evidence is the proof.
- Review speed is not a goal. A wrong CONFIRMED harms a real
  author; a wrong FALSE-POSITIVE hides a real risk. Both
  errors are recorded when found later, with a correction note
  that names the original decision.
