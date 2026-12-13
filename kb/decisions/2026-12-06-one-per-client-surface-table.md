---
date: 2026-12-06
decided_by: Claude (session lead), under Sattyam's order to build every item
recorded_by: sattyamjjain
area: machine-discovery
status: accepted
source: completeness gap analysis (defect D5) and build plan items R1 to R4, 6 Dec 2026; PRs #1333 and #27
---
Every client file path lives once, as a row of `surfaces.CLIENTS`. `aak discover`, the scanners' readers,
`filekinds`, the pre-commit hook's file list and `discover --list-surfaces` all derive from that table. The
first table PR proved discovery's output identical before and after, before anything else changed.
`scanner_surfaces.SCANNER_SURFACES` (module to file kinds) and each row's `readers` both stay, cross-checked by
a test.

Why: `discover` and the scanners kept separate path lists and disagreed. Gemini CLI was listed as reading
nothing while `mcp_config` read `.gemini/settings.json`; Claude Desktop's config bypassed the core MCP rules; Kiro
and Roo paths were not where those clients keep files.
