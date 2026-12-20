---
date: 2026-12-20
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: Sattyam's "yes do it" on 20 Dec 2026 to Claude's CI timing review
---
Push a pull request first and let CI run the full suite. Before the push, run lint, mypy, `count-check`
and the test files the change touches. While CI runs, run what CI cannot: the self-scan diff against
`main`, and `report-check`, `fp-check`, `fp-instruction-check` and `neutral-real-configs-check` when the
change could move them. Run the full suite locally only to reproduce a CI failure, and then in a clean
worktree. This replaces the "full suite in a clean worktree" step of a work order's local gate.

Why: CI runs the same suite on six legs. The local run added about 25 minutes before every push (#1538
waited 25 minutes locally, then 45 in CI), and on a machine shared with other sessions it measured their
load as often as the code.
