---
date: 2026-10-03
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: domain
status: accepted
source: CLAUDE.md refresh session, 3 Oct 2026
---
A CLAUDE.md change goes through its own branch and pull request, like any code change, after
Sattyam has approved the diff. A line a change makes wrong is fixed in the same commit as that
change.

Why: a PR makes the change reviewable and lets CI's count guard read the new prose. Fixing a
stale line in the same commit keeps the file from ever describing code that no longer exists.
