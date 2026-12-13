---
date: 2026-12-06
decided_by: Claude (session lead); plan default O4-3, unchanged by Sattyam
recorded_by: sattyamjjain
area: integrations
status: accepted
source: MASTER-PLAN owner action O4-3, 6 Dec 2026; #59 CI templates, shipped in 0.7.0
---
The CI templates for Azure DevOps, Jenkins, Bitbucket, CircleCI and Tekton (and GitLab beyond its
parse checks) ship tested by parsing and `tests/test_ci_templates.py` only. Each docs page says no live
run on that platform is recorded yet. After a real run, replace that line with the run date.

Why: a live run needs accounts on each platform, which only Sattyam can create. Shipping with an honest
footer beats holding the templates, and the footer stops anyone claiming they were run.
