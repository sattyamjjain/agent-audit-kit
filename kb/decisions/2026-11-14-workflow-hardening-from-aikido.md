---
date: 2026-11-14
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: session of 14 Nov 2026 ("work through the Aikido list one item at a time"); PRs #1251, #1252, #1254
---
Every third-party action is pinned to a commit SHA (53 tag references), every workflow is read-only at the top
with each write permission on the job that uses it, and `actions/checkout` drops its credential on every step
except the jobs that `git push`.

Why: these were the real items in an Aikido triage of 58 rows (4 real, 47 deliberate fixtures or examples, the
rest false positives or documented decisions). AAK's own self-scan dropped 12 findings as a result.
