---
date: 2026-11-10
decided_by: Claude (release session), under Sattyam's instruction to release
recorded_by: sattyamjjain
area: releases
status: superseded-by 2026-12-09-recreate-tag-that-published-nothing.md
source: session of 10 Nov 2026; v0.6.33 and v0.6.34
---
When a pushed tag's release run fails, leave the tag where it is and cut the next patch. v0.6.33 failed twice on a Python 3.9 timing test and published nothing, so 0.6.34 was cut, and its CHANGELOG says 0.6.33 never published.

Why: moving a pushed tag was treated as destructive, following the v0.6.32 precedent.
