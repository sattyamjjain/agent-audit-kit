---
date: 2026-10-20
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: ZCode CVE-2026-88755 disposition
---
A ledger row's CVSS is the score at disposition. A later NVD or CISA-ADP score is not written back.
When a vendor bulletin states a score the record lacks, record the stated score and note any
mismatch with its vector.

Why: the ledger is an audit trail of what was known when the call was made. Rewriting scores would
silently change past rulings' context.
