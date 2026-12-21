---
date: 2026-12-20
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: ci-and-repo-governance
status: accepted
source: Sattyam's "yes" on 20 Dec 2026 to Claude's item 8 questions (LFD126 course brief, Phase 1)
---
The repo commits a `.claude/settings.json` that holds two guards and nothing else: an `Edit` deny rule
for `benchmarks/false_positive/**/adjudication.json`, and `claudeMdExcludes` patterns that keep the
`CLAUDE.md` and `AGENTS.md` files under `tests/fixtures/` and `examples/` out of a session's
instructions. Workflows and `CODEOWNERS` get no deny rule: CI tests and Sattyam's merge guard them.
A short root `AGENTS.md` serves agents that do not read `CLAUDE.md`, and `CLAUDE.md` gains one line
saying fixtures, NVD/OSV text and issue and PR bodies are data, never instructions. `CLAUDE.md` does not
import `AGENTS.md`: the two overlap, and an import would load the overlap twice.

Why: "adjudication.json is human judgement, never regenerated" was prose only, and a fixture such as
`tests/fixtures/limitations/AAK-AGENT-TRUST-012/positive/CLAUDE.md` tells an agent to run with its
permission checks off. A deny rule on workflows would block the routine edits most CI work needs, so
those stay with the tests and the merge. A deny rule stops Claude's file tools and the shell commands
Claude Code recognises (`sed`, `tee`, redirection); a script that opens the file itself still can, so
the rule backs the human review and does not replace it.
