---
date: 2026-12-16
decided_by: Claude (session lead), under Sattyam Jain's standing instruction to keep disposing the watcher's records
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: the 44 records of 15 December (36 on mcp-atlassian), disposed in the 2026-12-16 ledger section; kb rulings "one fix, one row" (context-mode, 2026-12-10) and "a record fixed in the same vendor release as an existing rule joins it"
---
When one CNA publishes many records on one package at once (VulnCheck's 35 mcp-atlassian records
of 15 December, fixed across eight releases), each fix release gets one pin row and one rule, at
the highest severity of its records, and `records` names each record from the first release whose
sdist ships its code. A record fixed in the same release as an existing rule joins that rule
instead, even when its code starts earlier than the rule's range: the row's `introduced` moves
down to the earliest record and `records` keeps every older record named from its own start
(the 2026-11-11 upload-guard rule now starts at 0.3.1, its own record still named from 0.22.0).
A CRITICAL record keeps a rule of its own beside a HIGH rule of the same release.

The image rows follow the package rows: `_ImagePin` takes `records` too, so a tag names only the
records its release has, and an image row's `cves` list the same ids.

The 16 Dec order, written before this design existed, proposed two CRITICAL pins and a ledger line
leaving the other 34 records to the MEDIUM CVE-2026-149066 rule; the design stayed, since a HIGH
record never joins a MEDIUM rule and a finding should name the records its release has.

Why: a row per record would report one declaration a dozen times for one upgrade; one row for the
whole drop would name records a release lacks, which the ledger's precision rule forbids. One row
per fix release gives one finding per upgrade a user has to make.
