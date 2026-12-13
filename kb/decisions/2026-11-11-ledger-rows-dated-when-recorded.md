---
date: 2026-11-11
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: CVE batch #1221 (49 Langflow rows)
---
A ledger row carries the date it is recorded, in UTC, even when an older floor already reported the
CVE. The 49 Langflow rows were dated 11 Nov though the 1.13.0 floor had covered them since 30 Oct,
and the section says so. A work-order block disposed a day late is dated the day it merges, with a
sentence saying why.

Why: "the published number shouldn't take credit we never recorded." It moved the 90-day p90 from 7
to 13 days, and that is the honest figure.
