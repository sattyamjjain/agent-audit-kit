---
date: 2026-10-10
decided_by: Sattyam Jain (owner), in his session
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: superseded-by 2026-10-20-scorecard-v2-5-0-keeps-step-timeout.md
source: session of 10 Oct 2026; PR #940
---
Hold `ossf/scorecard-action` at v2.4.3, put a 15-minute timeout on the Scorecard step, and have Dependabot skip
v2.4.4.

Why: v2.4.4's Vulnerabilities check resolved the unhashed requirements fixtures against PyPI and hung on every
push to `main` from 5 Oct. The job-level limit cancelled the run, and a cancelled run does not read as red, so the
hang went unnoticed for five days.
