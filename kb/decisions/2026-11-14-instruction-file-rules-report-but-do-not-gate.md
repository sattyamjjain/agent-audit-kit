---
date: 2026-11-14
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: issue #945; PR #1248 merged 14 Nov 2026 on Sattyam's "merge open prs"
---
The instruction-file rules (AAK-AGENT-001 CRITICAL, -003 and -006 HIGH) keep their severities but fail
no build until `benchmarks/false_positive/RESULTS.md` states their precision. They sit in
`rules/gating.py` `HELD`; gates list them under "Reported, not gating". Rules added later that judge
free text an agent reads joined the same hold. Publishing the number and emptying the set happen in the
same change.

An earlier session (10 Oct) held this change back and never combined it, because a classifier read it
as a CI bypass and Sattyam had not chosen it explicitly. He chose it by merging #1248.

Why: Sattyam's 25 Sep 2026 post promised a measured benign slice of instruction files before any rule
reading them could fail a build at HIGH. From 0.6.8 to 0.6.36 three of them failed `--ci`, the Action
and the pre-commit hook anyway.
