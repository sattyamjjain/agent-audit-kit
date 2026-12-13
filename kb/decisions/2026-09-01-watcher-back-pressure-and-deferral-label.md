---
date: 2026-09-01
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: v0.3.91 release stall; scripts/cve_watcher.py; docs/RELEASING.md section 5
---
The watcher files at most 5 issues per run and none while 10 untriaged issues are open. Its NVD
window widens from 48 hours to 7 days so held records are still found when the queue drains. A
`cve-deferred` issue (read, with a disposition comment) no longer blocks the release gate.

Why: one week the watcher opened 27 issues, eight from one advisory batch, and an empty queue became
a state the repo could not reach on purpose. v0.3.91 sat unpublished for a day. Every one of the 27
was a real MCP CVE, so the fix was a rate limit, not a narrower relevance filter.
