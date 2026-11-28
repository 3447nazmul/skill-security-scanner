# Responsible Disclosure Policy

When a scan finds a live vulnerability in a public skill, the
finding is disclosed to the skill's author BEFORE any public
mention: no paper, no post, no dataset row naming the skill,
no conference talk. Public counts may describe patterns in
aggregate, but a named skill appears only after its disclosure
record is closed.

## Steps

1. **Verify.** The finding passes the two-pass review in
   references/review-protocol.md and is CONFIRMED. An
   unreviewed finding is never disclosed and never published.
2. **Contact.** Write to the author through the public contact
   the skill itself lists: repo issues, a listed email, or the
   registry profile. Keep the message factual: the gate, the
   check, the file and line, the evidence, and what fix would
   close it. No blame, no threats, no deadline pressure beyond
   the stated wait. If no contact exists, record every attempt
   made and where it was looked for.
3. **Wait.** Default 30 days from the first contact. If the
   author responds and is actively fixing, extend to 90 days
   and record the new date. If the author confirms the finding
   is intended behavior with a stated reason, record that and
   close the record as DISPUTED with the reason quoted.
4. **Decide.** After the wait ends, or after the author ships a
   fix, the record closes as FIXED, UNFIXED, or DISPUTED. Only
   then may the skill be named publicly, with the record
   attached. If the author never replies, the record closes as
   UNFIXED after the wait, and the public mention states
   plainly that no reply was received.
5. **Log.** Every step goes in one disclosure record per
   finding (templates/disclosure-record.md) plus one line in
   the disclosure log: finding reference, skill, author
   contact used, dates, decision. The log carries hashes and
   references only, never payloads.

## Rules

- Never publish exploit details that let a reader copy the
  attack without the fix. Describe the pattern and the fix.
- Never contact an author with an automated bulk message. One
  finding, one message, one human reading it first.
- Never shorten the wait because a paper deadline is near. The
  deadline moves; the wait does not.
- A finding in a skill the author has already removed from its
  registry still gets a record, marked REMOVED, with the
  removal date if known.
