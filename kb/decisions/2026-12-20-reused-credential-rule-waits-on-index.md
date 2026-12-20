---
date: 2026-12-20
decided_by: Claude (session lead), delegated by Sattyam Jain on 20 Dec 2026
recorded_by: sattyamjjain
area: benchmarks-and-research
status: accepted
source: session chat of 20 Dec 2026 ("for 7 you do it"), item 7b of the programme work list
---
Do not build the reused-credential rule (one credential value or variable given to two or more servers
in one MCP config, W10 item a) now. Revisit it after Sattyam's decision on what the MCP Security Index
may show, which he takes after legal advice.

Why: a file decides the rule, but it would report configs the Index grades, so it would move published
grades, and R4 holds what the Index shows until that decision
([2026-12-19-index-output-unchanged.md](2026-12-19-index-output-unchanged.md)).

Consequence: the out-of-scope register row (`agent_audit_kit/output/coverage_boundaries.py`, rendered
into `docs/coverage/out-of-scope.md`) says it is waiting on the Index decision (R4). AAK-MCP-003 and
AAK-SECRET-007 still report each literal secret in a server's `env` block.
