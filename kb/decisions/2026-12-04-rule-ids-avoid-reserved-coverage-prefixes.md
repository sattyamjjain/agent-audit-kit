---
date: 2026-12-04
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: work order of 4 Dec 2026, item 3; PR #1309
---
The ordered id AAK-MCP-SCHEMA-REF-FETCH-001 shipped as AAK-MCP-TOOL-SCHEMA-REF-FETCH-001. No rule id may
start with a prefix `output/coverage_map.py` reserves for an MCP 2026-07-28 surface (`AAK-MCP-META`,
`AAK-MCP-APPS`, `AAK-TASKS`, `AAK-MCP-SCHEMA`) unless the rule truly covers that surface. Rename the
rule; never edit the table.

Why: an id under a reserved prefix marks that surface covered, fails
`test_reserved_surfaces_status`, and makes `docs/coverage.json` claim coverage AAK does not have. The
`$ref`-fetch rule reads how a client resolves a tool schema, not the JSON Schema 2020-12 surface the
prefix stands for.
