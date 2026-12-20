---
date: 2026-12-20
decided_by: Claude (session lead), under item 4 of the LFD126 course brief relayed by Sattyam Jain (owner) and the session's order to claim no precision nothing measured
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: chat, 20 Dec 2026, LFD126 Phase 1 item 4; benchmarks/neutral/real_configs, settings_helpers and pq_readiness results
---
A SARIF rule descriptor claims `precision` only from that rule's own published count, in
`agent_audit_kit/rules/precision.py`:

- 10 or more adjudicated findings, the per-rule minimum of the real-configs study. A smaller
  sample says how rarely a rule fires, not how precise it is (the PQ-readiness page says so of
  its rules with 4 and 9 hits).
- `high` at a point precision of 80% or more, `low` below it. 80% is the bar every precision
  page in the repo uses to let a rule gate. No rule gets `very-high` or `medium`: nothing
  published separates those levels.
- A held rule never claims `high`. It leaves `HELD` in the change that publishes its number, and
  claims the level then.
- Every other rule has no `precision` key. On 20 Dec 2026 that is all but six rules: the four
  PQC rules at 100% and AAK-PERM-AUTOAPPROVE-001 at 13 of 14 claim `high`, and AAK-MCP-003 at
  13 of 31 claims `low`.

Why: until then every descriptor said `high`, held rules included. GitHub orders results by
level and precision, so the claim moved unmeasured findings up. The one aggregate number,
35 of 68 (51%) for the detection rules on real configs, does not support `high` for every
rule, and an aggregate says nothing about one rule. `tests/test_sarif_precision.py` checks
each row against its results file, and fails when one of those files measures a rule on
enough findings that has no row, so the table cannot drift from the pages.
