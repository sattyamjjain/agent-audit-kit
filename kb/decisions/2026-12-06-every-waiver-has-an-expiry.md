---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: completeness build, Phase 1 planning, 6 Dec 2026; shipped in 0.7.0
---
Every waiver in `.agent-audit-kit.yml` needs `rule`, `reason`, `owner` and `expires` (YYYY-MM-DD, valid
through that day, UTC). A missing field, or a malformed entry, exits 2 naming the entry. Past its date a
waiver stops suppressing and the finding reports again, carrying the expired waiver as a rejected
suppression. AAK warns when `expires` is more than 365 days out. An org policy can cap waiver length
(`floor.waivers.max-days`).

Why: a waiver without an end date is a permanent ignore nobody revisits. A malformed entry fails loudly
because the file can come with a repository, and a typo would otherwise hide nothing or everything.
