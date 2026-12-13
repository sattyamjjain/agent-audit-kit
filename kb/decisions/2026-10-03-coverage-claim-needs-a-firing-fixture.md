---
date: 2026-10-03
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: session of 3 Oct 2026, CVE-2026-55096 and follow-up #855
---
A rule claims a CVE only when a fixture built from the upstream source at the affected tag makes it
fire. AAK-SSRF-TOCTOU-001 was not widened for CVE-2026-55096 and does not cite it; a version pin
covers the CVE, and a test asserts the shape rule's miss. A guard renamed until the rule fires is not
a fixture.

Why: the shape rule did not fire on the real upstream names. Citing the CVE would have been false
coverage on a public ledger.
