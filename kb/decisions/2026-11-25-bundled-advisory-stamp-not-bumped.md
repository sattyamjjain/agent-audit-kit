---
date: 2026-11-25
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: session of 25 Nov 2026
---
Never move a bundled feed's `generated_at` or `checked_at` by hand. The date moves only when a refresh actually reads the source.

Why: the bundled advisory feed was hand-picked then, so a new date would have claimed a check nobody made. The real fix for its age came on 6 Dec: each release cut rebuilds it (2026-12-06-release-pr-refreshes-feeds.md).
