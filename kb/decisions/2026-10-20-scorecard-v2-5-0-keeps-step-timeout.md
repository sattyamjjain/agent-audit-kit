---
date: 2026-10-20
decided_by: Sattyam Jain (owner), in his session
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: session of 20 Oct 2026; PR #1046 (later #1273 moved to v2.6.0)
---
Move Scorecard to v2.5.0, which ships the fix, and keep the 15-minute timeout on the step, not the job. #1273
later moved it to v2.6.0, after checking the pinned SHA against the signed tag.

Why: a step that runs out of time fails the run; a job that runs out of time is cancelled and looks not-red. A
healthy run takes under three minutes. The workflow and `dependabot.yml` comments still describe the v2.4.3
hold.
