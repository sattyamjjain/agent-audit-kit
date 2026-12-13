---
date: 2026-12-09
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: Sattyam's approval of list A on 9 Dec 2026 (item A11); .github/ruleset-main-step-b.json
---
Step B is live. `main` requires a pull request (no approving review) and eight checks: the five Linux test legs,
the Windows and macOS legs, and "Rendered counts match the registry". No bypass actors; strict up-to-date off.
The repository setting "Allow GitHub Actions to create and approve pull requests" was turned on the same day,
and a coverage-page bot PR (#1377) then opened as designed.

Why: protect `main` now that no workflow pushes to it. The Actions setting waited for Sattyam's explicit yes
because it also lets Actions approve PRs. Before requiring PRs, Claude checked that no workflow pushes to `main`
and that no CI path filter would leave a PR waiting forever for a required check.
