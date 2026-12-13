---
date: 2026-12-03
decided_by: Claude (hook lane), as the lead's brief allowed
recorded_by: sattyamjjain
area: scanners
status: accepted
source: work order of 3 Dec 2026 (hook verdicts by interpreter); PR #1306
---
A PreToolUse hook whose Python script is missing is reported as LOW AAK-HOOK-MISSING-BLOCKS-001, not as the
HIGH fail-open finding. The verdict depends on the interpreter's measured exit code for a missing script.

Why: Python exits 2, which a PreToolUse hook reads as "block", so saying the tool call runs would be false. The
setup fails closed and shows itself on first use. Availability is still in scope (nine denial-of-service rules
exist), so the case is reported rather than dropped.
