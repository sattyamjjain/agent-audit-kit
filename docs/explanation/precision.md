# Precision: what has been measured

A scanner that cries wolf gets switched off, so every precision or recall number AAK
publishes sits in a `RESULTS.md` beside the script and the data that produced it.
Each says how and when it was run, and a rate comes with its sample size and a Wilson
95% interval. The numbers are not copied onto this page: a copy would go stale the
day a benchmark is re-run, and the `RESULTS.md` is the one the checks hold to its
data. This page says what each measures and where it stands.

The rates themselves are in one generated table on
[Accuracy: every figure in one table](accuracy.md), read from the results files and checked
against them, with each rate's denominator, interval, and whether it is held out or tuned.

## How a number gates a rule

A rule whose precision has not been measured can still report, but it does not fail
a build. `agent_audit_kit/rules/gating.py` holds those rules, each with its reason
and the `RESULTS.md` that will release it: the instruction-file rules, the data-flow
rules for a language new to data flow, and a settings-helper rule. A scan lists their
findings under "Reported, not gating", and a rule leaves the list in the change that
publishes its number.

The same counts decide the `precision` a SARIF report gives a rule, which GitHub uses
to order code-scanning results. A rule measured on 10 or more adjudicated findings
claims `high` at 80% or more and `low` below it; a held rule never claims `high`, and
a rule nothing has measured claims no precision at all
([SARIF reference](../reference/sarif.md#rules)).

## The measurements

| Measurement | What it measures | State |
|---|---|---|
| [Benign-slice false positives](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/RESULTS.md) | HIGH and CRITICAL findings on public MCP server configs that are not attacks, each one judged by hand | measured |
| [Instruction-file slice](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/false_positive/instruction_files/RESULTS.md) | the same, for `CLAUDE.md`, `AGENTS.md` and the other instruction files | pending adjudication; states no rate yet |
| [MCPTox recall](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/mcptox/RESULTS.md) | how many of a public set of poisoned MCP tools the rules flag, and how often they fire on the clean tools beside them; post-tuning since 2026-12-09 (rules were changed after their authors had looked at the set, so it is not held out), with the untuned 2026-10-12 run in its History | measured |
| [MaliciousSkillBench held-out split](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/neutral/msb/RESULTS.md) | how many malicious Agent Skills from the held-out sources of a third-party benchmark the rules flag, with no model, and how often they flag the benign skills beside them; untuned, with the plan locked before the run | measured |
| [`--llm-scan` per model](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/llm_scan_eval/RESULTS.md) | the opt-in LLM pass on the same MCPTox set, per model and run | measured |
| [Scanner shootout](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/neutral/shootout/RESULTS.md) | AAK 0.7.0, untuned, on the two frozen corpora of an outside tool-poisoning benchmark (mcp-scanner-shootout), with flag rules registered in 0.7.0 before it ran; scored by AAK's re-implementation of that benchmark's harness, not its own | measured |
| [AAK-MCP-001](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/aak_mcp_001/RESULTS.md) | how much of the unauthenticated-server rule's hit count is servers that authenticate with OAuth at connect time | partly measured; the true-positive rate waits on hand verdicts |
| [Post-quantum rules](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/pq_readiness/RESULTS.md) | precision of the static `AAK-PQC-*` rules on files from public repositories | measured |
| [Data flow in new languages](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/taint_polyglot/RESULTS.md) | precision of the Java, Kotlin, C#, Go, Ruby, PHP and Swift data-flow arms | not run yet; those rules are held |
| [Hook files of other clients](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/hook_files/RESULTS.md) | reach and precision of the hook rules on clients other than Claude Code | reach measured; precision not yet |
| [Settings helpers](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/settings_helpers/RESULTS.md) | reach and precision of the rules on settings keys that run a command or skip an approval prompt | reach measured; precision measured from AI-rated verdicts (AAK-SETTINGS-HELPER-002 on one finding, below its bar, so still held) |
| [CVE pre-screen](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/cve_prescreen/RESULTS.md) | a backtest of the model-assisted pre-screen that sorts new CVE records for a maintainer to read | measured |
| [Determinism](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/determinism/RESULTS.md) | whether repeated scans of the same files give the same findings | measured |
| [Fudan CVE ground truth](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/neutral/fudan_cve/RESULTS.md) | recall on the ten CVEs an outside study (arXiv 2607.11086) used as ground truth, with AAK's CVE pins on and off | waiting: the paper names no affected server; the analysis plan is pre-registered |
| [Real MCP configs](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/neutral/real_configs/RESULTS.md) | precision of HIGH and CRITICAL findings on MCP client configs from public repositories outside the State of MCP crawl, drawn after the rules were frozen, each finding judged by an AI rater (Claude Opus 5.5, on Sattyam's instruction; not independent of the rules) | measured, AI-rated; AAK-MCP-003 fell below its bar and is held; narrowed, it re-measures at 13 / 15 (tuned on the rated sample, not held out) and stays held until a held-out measurement |
| [Large-repo timing](https://github.com/sattyamjjain/agent-audit-kit/blob/main/benchmarks/large_repo/RESULTS.md) | wall time and memory on a generated monorepo of about 15,000 files | measured |

A "pending" or "not run yet" row means the page states no rate. For the
instruction-file slice, `make fp-instruction-check` fails if one appears before the
hand verdicts behind it exist.

## Outside graders

[Third-party grading](../benchmarks/third-party-grading.md) records what happened
when AAK went to be graded by outside benchmarks, including the attempts that
returned no grade.
