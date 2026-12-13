---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: benchmarks-and-research
status: accepted
source: completeness build decisions log, D3 and R26 (6 Dec 2026)
---
The benchmark harnesses (the State of MCP report, the FP benchmark, MCPTox) read a committed feed snapshot, `benchmarks/feed_snapshot/`, and the report's `results.json` records each snapshot file's SHA-256.

Why: each release now refreshes the bundled feeds. Without a snapshot every refresh would move published figures and force a report version that measured nothing new.
