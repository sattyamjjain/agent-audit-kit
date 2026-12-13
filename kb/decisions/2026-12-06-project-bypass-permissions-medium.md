---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: completeness build planning of 6 Dec 2026
---
`defaultMode: bypassPermissions` in a project or local Claude Code settings file is reported as AAK-AGENT-TRUST-003
at MEDIUM, one level below the registry's HIGH, which the user's own settings file keeps. The evidence notes
that older clients still honour it.

Why: Claude Code ignores that value from project and local settings since v2.1.257. The finding shows intent and
what older clients do, not today's effect.
