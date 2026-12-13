---
date: 2026-12-04
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: 0.6.37 re-cut (31 test failures)
---
A batch test that reads its `CHANGELOG.cves.md` section matches the heading under any label,
`(unreleased)` or `(vX.Y.Z)`, and finds its own section among same-date ones by a pattern. Lane
briefs require it.

Why: the release cut relabels `(unreleased)` sections with the version, and 31 batch tests broke on
the 0.6.37 re-cut.
