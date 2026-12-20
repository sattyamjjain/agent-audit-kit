---
date: 2026-12-20
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: Sattyam's "yes do it" on 20 Dec 2026 to Claude's CI timing review, which measured #1538's run
---
On pull requests the timing tests run on Python 3.9 and 3.13 only, in two parts, each part on its own
runner beside the test legs, with one required check, "Timing tests", that fails unless every part
passed. The report scans and the proxy client tests leave the 3.12 leg for a "Reports and proxy" job,
also required. Python 3.10 to 3.12 run their timing tests after each merge to `main`, and the release
`test` job runs every version's, so a release still waits for all five.

Why: a pull request waited about 45 minutes for CI, and up to 66 on a slow runner. On #1538's 3.12 leg
the suite took 7.5 minutes, the timing tests 16.7 one at a time (77% of it the 664 rows of
`tests/test_stalls_line_lookups.py`), and four scans of the repo 14.9. Every leg repeated the timing
tests. They must run alone, or they measure the runner's load, so they get their own runners rather
than going parallel. Two parts are about 8 minutes each and keep them off the critical path; a third
part would only take one more runner from a pool that pull requests already share. Sattyam asked for
the change that is neither more nor less than needed.

What it needs: the live `main` ruleset gains "Timing tests" and "Reports and proxy (Python 3.12)" after
the change merges, never before, or every open pull request waits for checks its run never reports.
