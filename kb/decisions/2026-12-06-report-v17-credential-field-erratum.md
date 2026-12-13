---
date: 2026-12-06
decided_by: Claude (session lead), shown to Sattyam for his OK
recorded_by: sattyamjjain
area: benchmarks-and-research
status: accepted
source: completeness build (6 Dec 2026); State of MCP report v1.7
---
Report v1.7 replaced "424 of 424 (100%) hardcode a static secret" with "424 of 1,648 (25.7%) carry a credential field in the config itself ... The check reads which field is present, not its value", backed by a new `results.json` field and an erratum section. No other figure moved.

Why: the old line was circular, since the check never reads the value, and wrong: 392 of the 424 were registry configs whose only value is the `${SECRET}` placeholder AAK's own fetch script writes.
