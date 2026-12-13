---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: completeness build, items #44 and #47 (6 to 7 Dec 2026)
---
AAK's self-scan keeps its MEDIUM findings on AAK's own MCP Registry `server.json` (AAK-MCP-005 on its `uvx`
launch) and on the agent plugin's MCP configs (AAK-MCP-005, AAK-MCP-ATTEST-001), with no waiver.

Why: AAK flags every `uvx` launch the same way. Waiving or reshaping its own files to dodge its rules would be
gaming them. CI's self-scan gates on CRITICAL only, so these do not block.
