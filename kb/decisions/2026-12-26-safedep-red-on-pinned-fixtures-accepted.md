---
date: 2026-12-26
decided_by: the session lead, on Sattyam's delegation of 25 Dec 2026
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: the lead's rulings on the 26 Dec CVE batch (#1665), question 5
---
SafeDep's check failing on a CVE batch's fixtures is accepted. On #1665 it failed on the stata-mcp
fixtures, which pin vulnerable releases on purpose (and the package is AGPL-3.0). SafeDep is not a
required check. The fixtures stay as the pin reads them.

Why: a pin's positive fixture must name an affected release, or it proves nothing. A supply-chain
scanner that flags that release is reading the fixture correctly, and it gates nothing.
