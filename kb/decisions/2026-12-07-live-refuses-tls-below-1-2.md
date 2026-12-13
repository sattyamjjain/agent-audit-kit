---
date: 2026-12-07
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: runtime-and-live
status: accepted
source: 0.7.0 merge (CodeQL high alerts on PR #1358)
---
`--live` HTTP connections and the org-policy fetch set TLS 1.2 as the minimum version.

Why: the platform default still allowed TLS 1.0 and 1.1, and CodeQL's high alerts on that blocked the
merge. A security scanner should not negotiate down to broken protocols.
