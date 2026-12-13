---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: completeness research defect D2; PR #1331 (6 Dec 2026); MASTER-PLAN R23
---
The GitLab CI template runs two jobs. The gating job applies `AAK_FAIL_ON` (default high) and writes
JUnit with `artifacts: when: always`, so Free users see findings in the MR test summary. The report job
runs with `--fail-on none` and writes `--format gitlab-sast` as `reports: sast`, with `reports: sarif`
commented for Ultimate 19.2 and later. The template pins the released image through `AAK_VERSION`.

Why: GitLab ingests a report only from a successful job. The old template pinned 0.3.0, hundreds of
rules behind, and filed SARIF under `reports: sast`, which GitLab does not read. GitLab Free never shows
SAST in the Security tab.
