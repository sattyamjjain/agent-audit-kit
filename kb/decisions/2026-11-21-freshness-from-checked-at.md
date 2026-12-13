---
date: 2026-11-21
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 21 Nov 2026; PR #1272
---
The bundled malicious-release feed's age counts from the later of `generated_at` and `checked_at`. The refresh script writes `checked_at` on every successful run that decided every package, whether or not it added an entry; a dry run or a failed lookup leaves it alone.

Why: on quiet days nothing was added, `generated_at` stood still, and a feed checked that morning read as stale.
