---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: releases
status: accepted
source: completeness build decisions log, D11 (6 Dec 2026); PR #1335
---
The Docker image runs Python 3.13, pinned by digest, and 3.13 is in the CI matrix and in the tagged-commit release suite. Python 3.15 waits until it is a stable release.

Why: the package claimed 3.13 while CI tested 3.9 to 3.12, and the image and the Action ran `python:3.15-slim`, which only the release smoke run touched. The interpreter users run must be one CI tests.
