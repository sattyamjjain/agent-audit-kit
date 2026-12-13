---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: completeness build, Phase 1 planning, 6 Dec 2026; shipped in 0.7.0
---
SARIF from the CLI keeps suppressed findings as results with `suppressions[]`
(`--sarif-suppressed include`, the default). The GitHub Action's `sarif-suppressed` input defaults to
`omit` and leaves them out. Suppressed findings leave every count, score and gate either way.

Why: DefectDojo and other SARIF readers honour `suppressions[]`, so keeping them preserves the audit
trail. GitHub code scanning ignores that property and would open an alert for every accepted finding, so
the Action drops them.
