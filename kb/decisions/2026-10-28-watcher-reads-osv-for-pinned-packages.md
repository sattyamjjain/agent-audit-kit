---
date: 2026-10-28
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: work order of 28 Oct 2026; PR #1122
---
The watcher also asks OSV about every package the pin tables name (read from scanner source with
`ast`, since the job installs nothing). Records join the NVD list under one dedup and the same caps.
A record with no CVE alias is filed under its GHSA id and takes GitHub's score. An OSV outage costs
that source only.

Why: NVD's keyword search misses records for pinned packages whose text never says "MCP". Those are
exactly the records most likely to make a pin's floor stale.
