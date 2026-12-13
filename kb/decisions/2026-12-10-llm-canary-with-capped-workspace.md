---
date: 2026-12-10
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: runtime-and-live
status: accepted
source: owner runbook item 3, 10 Dec 2026
---
A weekly canary runs `--llm-scan`'s real hosted path against two Claude models, using a dedicated API
workspace capped at $2 a month (estimated under $0.40). A tool the model refuses counts as not
analyzed, and the canary fails on purpose when that happens.

Why: the deterministic suite never talks to a model, so it cannot see a retired model, a changed
provider or a refusal. The cap bounds the cost of an always-on check.
