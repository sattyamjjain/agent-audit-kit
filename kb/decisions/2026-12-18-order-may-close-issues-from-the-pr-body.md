---
date: 2026-12-18
decided_by: Sattyam Jain (the 18 Dec work order)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: 18 Dec work order, item 3 ("Close #1474 to #1478 with Fixes #n in the PR body")
---
A batch PR body may put "Fixes #n" before the issue numbers when the work order says so. The 18 Dec
Langflow batch does, for all ten Langflow issues it disposes (#1474 to #1483; the order named the
first five, the watcher filed the other five from the same bulletins). Without such an order, step 8
of the batch procedure stands: no closing keyword before an issue number. Either way the closing
comment (`## Disposition:` first) is still posted on each issue after merge.

Why: the order is the owner's instruction for that PR. GitHub then closes the issues on merge, which
the session cannot do itself (issue closes go to Sattyam as `!` commands), and the comment keeps the
record of why.
