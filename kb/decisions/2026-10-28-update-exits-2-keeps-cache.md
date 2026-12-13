---
date: 2026-10-28
decided_by: Claude (session lead), building the 28 Oct work order
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: PR body of the 28 Oct feature batch (shipped in 0.6.28)
---
`aak update` exits 2 when a feed fails to update, and that feed keeps its old cached copy. A new copy is written beside the old one and renamed into place only when complete.

Why: it used to exit 0 on a failed update, which reported success for a feed that had not changed.
