---
date: 2026-12-06
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: owner decisions of 6 Dec 2026 (completeness build, decision 1); shipped in 0.7.0 (PR #1358, 7 Dec)
---
`aak scan`, and `aak` with no command, exit 1 when a CRITICAL finding is left that no comment, waiver
or baseline accepts, with no `--fail-on` given. `--fail-on none` (or `fail-on: none` in the config)
restores the old exit 0. A run that failed only on the default says so in the last line of its FAILED
block. Surfaces that pass their own threshold (the Action, the GitLab template, the pre-commit hooks,
`--ci`) did not change.

The lead held the flip until the baseline feature existed, so teams could baseline first; both shipped
in the same release, 0.7.0, with the CHANGELOG recommending a baseline.

Why: a scan that exits 0 with CRITICAL findings lets CI pass. Before 0.7.0 the default was `none`, so
four CRITICAL findings exited 0, unlike ruff and zizmor. It is a breaking change, so it took a minor
version.
