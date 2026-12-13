---
date: 2026-12-06
decided_by: Claude (session lead); Sattyam confirmed the Amp case on 10 Dec 2026
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: completeness build, Phase 2 planning, 6 Dec 2026; Sattyam's runbook answers, 10 Dec 2026
---
Where a client's own docs contradict each other, or leave a file's scope unstated, AAK still reports
the setting at full severity and writes the uncertainty into the rule's limitation or the evidence. It
never goes silent.

Applied to Amp workspace MCP servers (Sattyam kept full severity on 10 Dec, the client table marks them
loaded "after approval") and to Cursor's project `permissions.json` (docs and forums disagree on whether
it loads).

Why: a silent pass on a setting that may be live reads as an all-clear. Stating the doubt lets the user
judge, and a later doc fix only changes a sentence.
