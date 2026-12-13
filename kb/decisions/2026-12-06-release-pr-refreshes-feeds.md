---
date: 2026-12-06
decided_by: Claude (session lead), within Sattyam's go-ahead for the build
recorded_by: sattyamjjain
area: releases
status: accepted
source: completeness build decisions log, D3 (6 Dec 2026); shipped in 0.7.0
---
The bundled feeds are refreshed inside the release pull request, not rewritten by `release.yml` after the tag. `release.yml`'s "Bundled feeds fresh at tag" job fails the release when a bundled feed is more than 2 days older than the tagged commit. Since 0.7.4 it checks the bundled KEV catalog too.

Why: 0.6.39 shipped an advisory feed 21 days old, so every offline scan of a new install warned on day one. The refresh belongs in the pull request because the tag must point at the bytes that get signed.
