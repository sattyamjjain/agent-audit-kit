---
date: 2026-12-06
decided_by: Claude (session lead); plan defaults O3-7 and R43
recorded_by: sattyamjjain
area: integrations
status: accepted
source: MASTER-PLAN R43 and owner action O3-7, 6 Dec 2026; shipped in 0.7.0
---
The config gate's default threshold is HIGH, while `aak scan` and `check-file` default to CRITICAL. Both
are documented. Claude Code's `ConfigChange` event blocks the reload of a changed file only on a
CRITICAL finding.

Why: the two defaults come from two owner decisions: decision 1 (scans fail on CRITICAL) and decision 3
(the gate denies HIGH and CRITICAL). The gate judges one edit before it lands, where a HIGH is cheap to
fix. `ConfigChange` gives no content from before the change, so new and old findings cannot be told
apart, and a HIGH there would block the user's own edits; PreToolUse already denies a HIGH an agent's
edit introduces.
