---
date: 2026-12-26
decided_by: the session lead, on Sattyam's delegation of 25 Dec 2026
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: the lead's rulings on the 26 Dec CVE batch (#1665), question 6
---
CVE-2026-159632 (`@yawlabs/fetch-mcp` 0.3.0 below 0.7.1) and CVE-2026-160128 (Go
`github.com/llm-d/llm-d-router` 0.4.0 through 1.1.0) get no ledger rows. They reached the bundled
feed when #1665 rebuilt it, but a 7-day watcher dry run on main did not list them, so the watcher
never files them. A batch may look at a pin for either, but only if a fixture proves it.

Why: a ledger row answers a record the watcher would file. An id written in the ledger hides that
record from the watcher for good, so a row for a record it never lists answers nothing. Both stay
in the bundled feed as NVD entries.
