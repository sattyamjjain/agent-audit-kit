---
date: 2026-12-20
decided_by: Claude Opus 5.5 (session lead), on the LFD126 course brief Sattyam asked for (item 5)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: LFD126 brief relayed by the ForMe session, 20 Dec 2026, item 5 (requirements C10, C13)
---
A `baseline-v1` entry may carry a `reason`, written by hand by whoever reviewed the finding. The reports
give it as the suppression's justification (SARIF `suppressions[].justification`, the JSON report's
`suppression.justification`) in place of "accepted in the baseline FILE".

- A missing reason is a note (`baseline-no-reason`, one per scan, counting the findings), never a
  failure or an exit code. Every baseline written before this has no reasons, and failing them would
  break every team that adopted AAK with one.
- A blank reason counts as none. A reason that is not a string makes the baseline unusable (exit 2), as
  a bad `count` does.
- `--create-baseline` over the same file keeps the reason of every entry still found, because the
  stale-entries note tells people to re-create the file to prune it; without this, pruning would wipe
  what reviewers wrote.
- The format stays `baseline-v1`: the field is optional and the schema already allowed extra keys, so a
  file written before still loads, and an older release reading a newer file ignores the key.
- A SARIF report read as a baseline has no place for a reason, so its note says to write a
  `baseline-v1` file instead.

Why: the course asks that every suppression carry a justification a human wrote and reviews (C10,
C13). The fixed text said only where the acceptance lived, never why.
