---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: completeness build decisions log, D3 (6 Dec 2026)
---
A stale feed copy that came bundled with the release prints a NOTE naming the release and how to fetch newer data. A stale cached copy from `aak update` keeps the WARNING.

Why: the bundled copy is as old as its release by design, so a warning on every offline scan of a new install was noise. A stale cached copy means the user's own refresh stopped.
