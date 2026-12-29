---
date: 2026-12-09
decided_by: Claude (session lead), under Sattyam's standing release ownership
recorded_by: sattyamjjain
area: releases
status: superseded-by 2026-12-29-release-tags-locked.md
source: session of 9 Dec 2026; v0.7.2 release
---
When a release gate fails before anything publishes, fix the cause in a pull request, then delete the tag and re-create it on the fix's merge commit. v0.7.2's first tag failed "Bundled feeds fresh at tag" (feeds 2.1 days old), every publish job skipped, and the tag was re-created at e6b418571. If anything was published (PyPI, GHCR or a GitHub Release), the tag never moves; cut the next patch instead.

Why: nothing had been published from the old tag, so no user could have pulled it (the same reason the 3 Nov plan gave for moving v0.6.32), and Sattyam's standing ownership covers re-tagging.
