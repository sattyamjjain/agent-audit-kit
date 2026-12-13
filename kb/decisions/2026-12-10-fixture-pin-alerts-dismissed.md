---
date: 2026-12-10
decided_by: Claude (session lead), under Sattyam's approval of list A (item A8)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: session of 10 Dec 2026; PR #1385
---
Everything CI, the image and the fuzz build install is hash-pinned (`requirements/*.txt`, `npm ci` lockfiles),
which closed 32 of Scorecard's 63 Pinned-Dependencies alerts. The other 31, all in deliberately unpinned test
fixtures, were dismissed as "used in tests" with a reason each, and only after a Scorecard re-scan confirmed the
32 had closed.

Why: the fixtures must stay unpinned to test the pin rules, so 10/10 on that check is out of reach by design.
