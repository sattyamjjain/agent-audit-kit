---
date: 2026-10-17
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: #1033
---
The watcher scores a record from NVD's Primary metric over any Secondary one, then by CVSS version
3.1, 3.0, 4.0, 2.0, and takes the severity band from that score. A record with no score keeps the
"(unknown CVSS n/a)" title and the `sev/unknown` label.

Why: the watcher read CVSS 3.1 only, so records scored only in CVSS 4.0 were filed with no score and
aged under the wrong budget.
