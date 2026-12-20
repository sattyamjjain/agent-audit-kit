---
date: 2026-12-20
decided_by: the real-configs decision rule (item 8), approved by Sattyam Jain (owner) by delegation ("for 6 you do it")
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: chat, 20 Dec 2026, item 6 of the work list; benchmarks/neutral/real_configs/RESULTS.md
---
AAK-MCP-003 (HIGH, a literal secret in an MCP server's `env` block) is in `HELD` in
`agent_audit_kit/rules/gating.py`: it reports at HIGH and fails no build.

- The real-configs study measured it at 13 of 31 on AI-rated verdicts (41.9%), under the plan's bar
  of 80% on 10 or more judged rows. Item 8 of that plan, fixed before any verdict, moves such a rule
  to `HELD` in a change made after the result merged. Twelve of its 17 false positives are
  `AWS_REGION` and `AWS_PROFILE` values its `AWS_` name test takes for secrets.
- `--ci` and the Action fail on HIGH, so this changes what their builds do. While it is held,
  AAK-SECRET-007 still stands down on a literal AAK-MCP-003 reports (`engine.py`), so neither rule
  fails a build on it. Whether a held rule should still stand another rule down is open.
- It leaves `HELD` only after a fix and a re-measure of the same 74-row sample with before and after
  counts. `tests/test_gating.py` fails if the held set and `results.json`'s `failing_bar` differ.

Why: the plan was pre-registered so that a rule measured below the bar is not argued back into the
gate. Tuning the rule on this corpus before the result merged was ruled out (R6).
