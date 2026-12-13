---
date: 2026-11-03
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: releases
status: superseded-by 2026-11-07-v0632-tag-not-moved.md
source: session of 3 Nov 2026
---
Move the v0.6.32 tag to #1178's merge commit once #1178 merges, and publish 0.6.32 from there.

Why: the v0.6.32 release run failed at "Test suite (tagged commit)" on two date-dependent CVE-latency tests and published nothing. #1178 fixed the tests, and no Release object or package existed from the old tag.
