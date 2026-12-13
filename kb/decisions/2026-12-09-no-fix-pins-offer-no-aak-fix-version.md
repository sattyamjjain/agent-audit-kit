---
date: 2026-12-09
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: CVE group b (#1384), NocoDB CVE-2026-47388
---
A pin row whose floor names no release on its registry sets `no_release=True`, and `aak fix` leaves
it out of the version raise. A test holds that.

Why: for NocoDB, `aak fix --unsafe-fixes` would have written `nocodb >=2026.5.1`, a version npm never
published, which breaks `npm install`.
