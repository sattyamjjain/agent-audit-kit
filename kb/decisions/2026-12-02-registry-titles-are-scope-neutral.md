---
date: 2026-12-02
decided_by: Claude (session lead), departing from the work order with the reason stated in PR #1304
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: work order of 2 Dec 2026, items 4a to 4c; PR #1304
---
Titles that a finding's scope would make false are written scope-neutral, and the scope goes at the end
of the evidence. AAK-TRUST-002 became "ANTHROPIC_BASE_URL overridden in Claude Code settings" (it said
"in project settings"); its evidence names user settings, project settings or project local settings.
AAK-AGENT-TRUST-003 became "Agent settings bake in trust / auto-approval". TRUST-006 and TRUST-007,
whose claims only hold for project files, skip the user settings file, as TRUST-008 and -010 do.

Why: the order asked for "user settings" in the titles once `--include-user-config` read
`~/.claude/settings.json`. A registry title is the same on every finding
(`tests/test_findings_match_registry.py`), so a per-scope title is impossible without a new id per
scope.
