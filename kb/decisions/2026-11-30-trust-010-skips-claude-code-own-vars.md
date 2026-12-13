---
date: 2026-11-30
decided_by: Claude (session lead), within the work order's rule
recorded_by: sattyamjjain
area: scanners
status: accepted
source: work order of 30 Nov 2026; PR #1303
---
AAK-TRUST-010 (a committed settings `env` that turns a guard off) does not report Claude Code's own
protection-off variables. The seven the docs name are kept out by name, and so are four documented variables
whose names hold guard words but turn no protection off. It skips the user's own `~/.claude/settings.json`, as
AAK-TRUST-008 does.

Why: Claude Code ignores those variables in a settings file's `env`, so reporting them would be false. The list
comes from Claude Code's docs, not the order.
