---
date: 2026-11-11
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: wave #1227 and batch #1234; a test added with the 6 Dec batch (#1328)
---
`CHANGELOG.cves.md` names only records that are disposed. Unbatched siblings, the rest of a vendor
bulletin, and records an agent deferred stay out of the ledger, prose included. They go in the PR
body, or by GHSA id. A record held by the watcher's caps may be disposed ahead of filing, and then
its row is marked "not filed".

Why: the watcher treats any id written anywhere in the ledger as tracked and never files it. Naming
an undisposed record would hide it for good.
