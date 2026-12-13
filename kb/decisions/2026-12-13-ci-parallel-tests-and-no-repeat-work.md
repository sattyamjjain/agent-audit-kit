---
date: 2026-12-13
decided_by: Claude (session lead), on Sattyam Jain's request
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: Sattyam's 13 Dec 2026 request to cut CI time and cost without over-engineering; PR #1429
---
CI runs the suite with pytest-xdist and stops repeating work: a newer push cancels a pull request's outdated
run, the Windows and macOS legs run on pull requests only (they are required checks there, so a merge has
already passed them), and each Linux leg scans the repository once, the other report formats staying on 3.12.

Why: from 1 to 13 Dec 2026, `ci.yml` was 94% of the repository's 63,400 runner minutes. pytest ran on one
core (pytest-xdist was never in the dev extra), each Linux leg scanned the repository four times, every merge
re-ran the whole matrix including macOS, and 26 superseded pull-request runs went on to the end. #1429's own
run took 192 runner minutes against 326 before, the slowest leg 38 minutes against 60.

The `timing` tests stay serial on the Linux legs: they bound CPU or wall time, and beside busy workers they
would measure the load. They are now the long pole. Running them in parallel too, or on fewer Python
versions, is the next lever if CI time still matters; neither was measured for flakiness yet.
