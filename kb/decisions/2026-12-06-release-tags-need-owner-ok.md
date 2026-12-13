---
date: 2026-12-06
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: releases
status: superseded-by 2026-12-08-standing-merge-and-patch-tag-ownership.md
source: completeness build decisions log, "Merge policy (owner, 2026-12-06)"
---
During the completeness build the coordinator may squash-merge a pull request once its diff is reviewed and CI is fully green. Release tags still need Sattyam's OK.

Why: a per-PR approval loop would have stalled a build of about a hundred items.
