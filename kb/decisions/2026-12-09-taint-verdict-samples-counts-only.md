---
date: 2026-12-09
decided_by: Claude (session lead), working Sattyam's approved list A
recorded_by: sattyamjjain
area: benchmarks-and-research
status: accepted
source: session of 9 Dec 2026; PR #1387
---
Committed verdict samples for taint findings carry only counts and checksums. The repository-by-repository entries stay in the local user cache. Hook and settings samples may name repositories, as main already publishes findings of that kind.

Why: the disclosure rule says a server's findings go public only 90 days after a private notice, or once a fix ships. Committing taint findings by repository and file would publish possible injection bugs in other people's MCP servers before any notice.
