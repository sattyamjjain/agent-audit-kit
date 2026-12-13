---
date: 2026-12-02
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: work order of 2 Dec 2026, item 5b; PR #1304 (merged 2 Dec)
---
The finding "permissions.ask is the control while bypass mode stays available" has its own id,
AAK-PERM-ASK-BYPASS-001 (HIGH). AAK-HOOK-FAILOPEN-001 now reports only hook findings.

The lane kept AAK-PERM-ASK-BYPASS-001 gating, unlike the instruction-file rules, though one of its
arms reads `CLAUDE.md`, `AGENTS.md` and `README.md`. One line in `rules/gating.py` would hold it;
whether to do so is Sattyam's open call.

Why: the finding was reported under a title about a PreToolUse hook even when no hook existed, which
the order called wrong. A registry title is the same on every finding, so a false title needs a new id.
It stayed gating because it already failed builds under the old id, and holding it would change what
those builds do. Moving the id closes the old GitHub alerts and opens new ones.
