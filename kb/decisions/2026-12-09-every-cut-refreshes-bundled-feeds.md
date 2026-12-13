---
date: 2026-12-09
decided_by: Claude (session lead), under Sattyam's standing release ownership
recorded_by: sattyamjjain
area: releases
status: accepted
source: session of 9 Dec 2026; PR #1376
---
Every release cut runs `make bundled-feeds`, commits the result, and passes `make bundled-feeds-check` on the release head. The one exception: when the pull request the release ships already refreshed every feed that day (0.7.4 relied on #1426's refresh, 0.1 days old).

Why: 0.7.2's cut copied 0.7.1's steps, which had no refresh step. Its first tag failed the 2-day freshness gate and nothing published.
