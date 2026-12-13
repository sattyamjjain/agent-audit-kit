---
date: 2026-12-06
decided_by: Claude (session lead), under Sattyam's approval of the build plan
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: completeness build planning, 6 Dec 2026 (MASTER-PLAN R31, Phase 5 questions); shipped in 0.7.0
---
Two pre-registered bars decide when a held rule may fail builds, written before any verdict:
- instruction-file and settings families: point precision of at least 80% per rule, ambiguous verdicts
  counted against, the Wilson 95% interval printed but not deciding;
- code-flow arms for a language new to data flow (Java, Kotlin, C#, Go, Ruby, PHP, Swift): 30 or more
  adjudicated findings with a Wilson lower bound of at least 60%, published in
  `benchmarks/taint_polyglot/RESULTS.md`.

AAK-SETTINGS-HELPER-002 is held the same way, since no settings files with those keys existed to
measure. Nothing leaves `HELD` before Sattyam's blind verdicts arrive; there is no deadline.

Why: unmeasured precision must not fail a user's build. Writing the bar first means it cannot move
after the results are seen.
