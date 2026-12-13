---
date: 2026-12-05
decided_by: Claude (session lead), in the PQC plan Sattyam approved ("do all of them")
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: PQC research and plan, 5 Dec 2026; PR #1327
---
No rule decides by today's date. A version threshold that will change when a release ships (Java 21's
hybrid key-exchange backport in 21.0.14, scheduled 19 Jan 2027) lives in a data file
(`data/pq_tls_defaults.json`) that a PR updates when the release lands. Until then Java 21 counts as
having no fixed release.

Why: a test that compared a committed page with today's date failed on the tagged commit and kept
0.6.32 off PyPI. A rule that changes its answer on a calendar date would make releases and published
numbers move with no commit.
