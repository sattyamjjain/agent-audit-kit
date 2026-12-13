---
date: 2026-10-30
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: releases
status: accepted
source: work order of 30 Oct 2026 ("Version stays 0.6.29 until I cut a release"); repeated in later orders ("Do not bump the version in this PR")
---
The version changes only in a `chore(release)` pull request. Feature, CVE-disposition and bot pull requests leave `pyproject.toml` and `__version__` alone and put their CHANGELOG lines under `## [Unreleased]`. A work order says when a cut happens. When an order allows one patch only, follow-up fixes merge without a bump and wait for the next cut.

Why: Sattyam decides when a release ships, and one bump per release keeps parallel branches from claiming the same version (#1203 and #1205 both claimed 0.6.33; the one that landed second took the next patch).
