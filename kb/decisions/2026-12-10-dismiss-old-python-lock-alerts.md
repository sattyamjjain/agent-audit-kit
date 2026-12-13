---
date: 2026-12-10
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: Sattyam's runbook answers, item 1, 10 Dec 2026
---
Dismiss as tolerable risk, with a note, the 148 Dependabot alerts that the hash-pinned lock files raised on the
Python 3.9 and 3.10 CI-leg pins. The two minimatch alerts were fixed separately (#1395).

Why: no fixed release supports those Pythons (sigstore 4.1.0 caps cryptography below 47 on 3.9), a re-lock
cannot clear them, and Scorecard does not count them.
