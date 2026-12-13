---
date: 2026-12-04
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: session of 4 Dec 2026 before 0.6.37 and 0.6.38; repeated 5 Dec before 0.6.39
---
When open `cve-response` issues block a release, dispose of them in a batch PR first rather than post
dated deferrals ("dispose them first"). The aim before a tag is zero open CVE issues, so held records
are disposed in a second batch too. Deferral stays available for work that is genuinely large.

Why: deferrals pile up and turn the daily ageing gate red; a disposed record is an answer users can
see on the next release.
