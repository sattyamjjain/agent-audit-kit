---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: MASTER-PLAN R46, 6 Dec 2026; `tests/test_plugin_dogfood.py`
---
AAK-HOOK-007 reports more than 15 hook handlers. AAK's own Claude Code plugin uses exactly 15. A handler
added to the plugin must first change how the plugin groups its handlers; the rule's threshold is never
raised to fit the plugin. The dogfood test fails otherwise.

Why: raising a detection threshold so AAK's own product passes would be gaming its own rule, and every
user's findings would move with it.
