# Finding Review Protocol

Every BLOCK verdict finding and every CRITICAL finding goes
through two passes before it counts in any confirmed total or
any public mention. WARN and lower findings are counted as
scanner output and are labeled as such; they skip this
protocol unless the operator promotes one for review.

## Study scope amendment (2026-11-29 decision, n=200 study only)

For the measurement study (sample size n=200, stratified,
decided 2026-11-29 in the research project), the general
rule above is replaced by this scope. The replacement applies
only to the study dataset; single-skill install decisions
keep the general rule.

- Pass 1 (Muse): every CRITICAL and HIGH finding, with an
  evidence pack in plain words (file, line, surrounding
  lines, gate explanation, quoted evidence).
- Pass 2 (author): CRITICAL and HIGH findings on
  BLOCK-verdict skills, PLUS a random 10 percent audit of
  CRITICAL and HIGH findings on WARN-verdict skills. The
  audit sample is drawn and recorded before review starts,
  so the audited set cannot be picked after seeing results.
- CRITICAL and HIGH findings on WARN-verdict skills outside
  the 10 percent audit stay scanner output, labeled as
  such. They never enter confirmed totals.
- CONDITIONAL-verdict handling (decided 2 Dec 2026,
  Option A): sampled skills with a determinate verdict
  (BLOCK/WARN/PASS) form the primary denominator.
  CONDITIONAL skills are excluded from the primary
  denominator and reported beside the headline rate
  with count, share, and reason per skill. Sensitivity
  bracket: the BLOCK proportion is also reported
  counting all CONDITIONAL skills as non-BLOCK (lower
  bound) and as BLOCK (upper bound). Pass 2 covers
  CONDITIONAL skills on the BLOCK rule (all their
  CRITICAL/HIGH findings) when the missing gate is
  Gate 1 or 1b (the detection gates); when the
  missing gate is Gate 2, 3, or 4 only, Pass 2
  covers them on the WARN rule (random 10 percent
  audit). A NOT RUN gate gets one documented retry
  before the CONDITIONAL label: re-fetch bytes,
  re-supply the provenance record, re-run the gate.
  Only a gate that fails twice, with both attempts
  logged, makes the skill CONDITIONAL. The study
  draw produced 0 CONDITIONAL skills, so the
  bracket was not needed; this amendment stands for
  any re-draw.
- Expected load (from the sample-size note, not measured):
  30 to 70 BLOCK-verdict skills at a 15 to 35 percent BLOCK
  rate, about 175 to 405 findings for Pass 2, about 6 to
  14 hours at 2 minutes per finding, spread over days.
- If the author's load proves too heavy, the audit fraction
  drops only by a documented amendment, never silently.
- Disputed classes go to UNCERTAIN, unchanged. Both passes
  CONFIRMED is still the only route into confirmed totals.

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
