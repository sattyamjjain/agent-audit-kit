---
date: 2026-11-12
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: session of 12 Nov 2026; reinforced 9 Dec 2026 after #1370
---
Even after Sattyam says "merge", a PR merges only once every CI leg has reported green, not when the first
checks to arrive are green.

Why: the CI test legs caught a timing failure that local runs missed. On 9 Dec #1370 merged early because a
wait script saw only the first check, and a flaky failure reached `main`; the script now waits for the main CI
legs. Since the 9 Dec ruleset the eight required checks enforce part of this.
