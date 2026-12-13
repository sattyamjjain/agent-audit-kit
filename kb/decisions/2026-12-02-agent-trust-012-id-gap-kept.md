---
date: 2026-12-02
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: work order of 2 Dec 2026, item 5a; PR #1304 merged on "merge all open prs", 2 Dec
---
The new instruction-file rule shipped as AAK-AGENT-TRUST-012, as the order named it twice, leaving
AAK-AGENT-TRUST-005 to -011 unused. None of them is in `RETIRED_RULE_IDS`; rule lint and the registry
tests accept the gap.

The lead flagged the gap in the PR as a decision before merge. Sattyam merged without asking for a
rename.

Why: ids are never reused once released, so a gap costs nothing, while renaming after release would
break alerts. Renaming before merge was the only window, and it was declined.
