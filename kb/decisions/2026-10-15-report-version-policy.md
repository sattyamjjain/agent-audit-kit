---
date: 2026-10-15
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: benchmarks-and-research
status: accepted
source: State of MCP report v1.1, PR #994
---
The State of MCP report's version changes whenever a published figure changes, and the change ships with a "What changed" table of every moved number. `test_whats_changed_table_adds_up` holds each row to the previous version plus its step deltas, and the newest column header must equal the `**Report version X.Y**` line. A pull request that moves `results.json` either cuts a new report version or leaves `results.json` alone.

Why: harness defects (configs written as `config.mcp.json`, which no supply-chain reader opens, and registry versions dropped) had moved headline numbers, and REPORT.md's grade table disagreed with `results.json` outside any `report:` marker. The policy needed teeth.
