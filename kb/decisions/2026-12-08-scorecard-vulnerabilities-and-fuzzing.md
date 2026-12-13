---
date: 2026-12-08
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: Sattyam's approval of section 1 on 8 Dec 2026; PRs #1369 and #1371
---
Fix Scorecard's Vulnerabilities and Fuzzing checks. Each of the 524 deliberately vulnerable fixture folders
carries an `osv-scanner.toml` marking it intentional (`make osv-ignores`), and a test fails on a new fixture
folder without one; osv-scanner went from 2,742 hits to 0. Atheris fuzz harnesses for the file readers run under
ClusterFuzzLite: on each PR that touches the package, and weekly.

Why: Vulnerabilities scored 0 ("693 vulnerabilities"), almost all from test fixtures, and there was no fuzzing.
Both checks scored 10 on 9 Dec. The fuzzing PR found and fixed three reader crash bugs.
