---
date: 2026-12-07
decided_by: Claude (session lead), subject to Sattyam's confirmation
recorded_by: sattyamjjain
area: integrations
status: accepted
source: completeness build #48, 7 Dec 2026; shipped in 0.7.0
---
`aak integrate claude` writes no `enabledMcpjsonServers` list. When it creates Claude Code project
settings beside a `.mcp.json`, it prints a note: the new file names no allowlist (AAK-TRUST-007 will
report it), how to list servers, and `aak fix --unsafe-fixes --rule AAK-TRUST-007` to add an empty list
that approves none.

Listed for Sattyam's confirmation; no answer is recorded yet.

Why: which project servers Claude Code starts without asking is a trust decision for the user. A tool
that auto-approves servers on install would do the thing AAK warns about.
