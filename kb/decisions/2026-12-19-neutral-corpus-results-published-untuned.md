---
date: 2026-12-19
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: benchmarks-and-research
status: accepted
source: programme order of 19 Dec 2026 (R6)
---
A result on a neutral corpus (one AAK's authors did not build) is published whatever it shows, with its
denominator and a Wilson interval, and labelled held-out or not as the facts require. No rule changes in
response to a neutral-corpus result until that result is merged to `main`, so the first published
number is the untuned one.

Failed and null runs are published beside the successful ones. Another tool's figure appears only as
that tool's own published figure, with its link and the date it was read, labelled as their run on
their harness.

Why: AAK's own false-positive figure rests on one finding and its MCPTox recall is post-tuning. A number
a stranger can reproduce on someone else's corpus is worth something only if nobody tuned toward it
first.

Consequence: the decision rule and analysis plan of each run are written into its RESULTS.md and locked
by hash before the run ([2026-12-06](2026-12-06-pre-registered-decision-rules.md)). A rule fix the result
suggests is a later PR with before and after counts.
