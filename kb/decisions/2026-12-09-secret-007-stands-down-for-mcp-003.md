---
date: 2026-12-09
decided_by: Claude (session lead), under Sattyam's approval of list A on 9 Dec
recorded_by: sattyamjjain
area: scanners
status: accepted
source: session of 9 Dec 2026 (re-check of the 28 Nov detection bugs); PR #1383
---
AAK-SECRET-007 (MEDIUM) stands down for AAK-MCP-003 (HIGH) on the same server env literal in the same file. It
keeps what AAK-MCP-003 does not report, such as JSON files AAK-MCP-003 does not read. AAK-MCP-003 carries the
same `aak fix` recipe, so the rewrite stays on offer.

Why: AAK-SECRET-007 skipped only the root `.mcp.json` by name, so at every other MCP config location it reported
the same credential AAK-MCP-003 already reported.
