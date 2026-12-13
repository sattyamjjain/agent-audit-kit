---
date: 2026-12-07
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: completeness build fixes F3 (6 Dec), F4 and F5 (7 Dec 2026); shipped in 0.7.0
---
Every path that reports findings applies what `aak scan` applies, in the same order: suppressions, the
advisory tier, the org policy and the config's severity overrides, and the root config's `rules`,
`exclude-rules` and `ignore-paths`. That covers `aak score` and its badge, `notify`, `report`,
`evidence`, `check-file`, `scan --stdin`, the language server, the MCP server's tools, the gate's notes
and the session summary. The config gate still decides on every finding, so what it denies did not
change.

Why: hiding advisory-tier findings only in `aak scan` made `aak score` and `aak scan --score` disagree,
which reads as a bug. Every surface must give one answer about one finding.
