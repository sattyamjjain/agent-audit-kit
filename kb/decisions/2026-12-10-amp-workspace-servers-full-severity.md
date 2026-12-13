---
date: 2026-12-10
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: machine-discovery
status: accepted
source: Sattyam's runbook answers, item 1, 10 Dec 2026; follow-up PR #1396
---
Amp's workspace MCP servers (`.amp/settings.json` and `.jsonc`) keep full rule severity. The surface table marks
them loaded "after-approval", citing Amp's workspace-settings docs, instead of "unknown".

Why: Amp's docs disagree on whether workspace servers load. This confirms the lead's 6 Dec call
([2026-12-06-report-and-state-uncertainty-when-client-docs-disagree.md](2026-12-06-report-and-state-uncertainty-when-client-docs-disagree.md)) to report at full
severity and state the doubt.
