---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: completeness build plan, item P0-15, 6 Dec 2026
---
The `main` ruleset goes on in two steps. Step A blocks only force-push and deletion, at once. Step B (a PR and
status checks required for everyone) waits until the bot workflows open PRs instead of pushing to `main`, and
one bot run has shown it.

Why: a ruleset's required status checks also apply to direct pushes, so turning them on first would have
blocked the bots that pushed to `main` (sync-rule-count, coverage-page, badge-ox-coverage, sync-repo-metadata).
The research had found `main` unprotected (the API answered 404).
