---
date: 2026-10-17
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scanners
status: superseded-by 2026-12-20-unread-agent-config-is-incomplete.md
source: hardening batch session of 17 Oct 2026; PR #1053
---
A file a reader refuses (too deep, too large for a parser, a crafted shape) is reported per file as an INFO
`AAK-INTERNAL-SCANNER-FAIL` finding, filed by the engine. The scan is then INCOMPLETE and exits 1 unless
`--allow-scanner-failure`. Non-regular files (FIFOs, devices) are skipped in silence. A size cap is silent
too, but the rule's limitation states it.

Why: no silent false all-clear on crafted input. A refused file must cost only itself, and the user must see
that something went unread.
