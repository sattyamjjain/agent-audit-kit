---
date: 2026-11-29
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: lead's correction to the 29 Nov lane (CVE-2026-138034); first done for CVE-2026-46555 on 17 Oct
---
Each CVE has exactly one table row in `CHANGELOG.cves.md`. A later batch that answers an
already-ruled record again (asked by an order, or re-judged) writes prose in its own section and adds
a pointer from the old ruling, never a second row.

Why: `cve_latency.py` dates every row by its section heading, so a second row re-dates the CVE and
corrupts the latency page.
