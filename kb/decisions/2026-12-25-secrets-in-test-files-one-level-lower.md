---
date: 2026-12-25
decided_by: Claude (fix-secrets agent) proposed it; approved by Sattyam Jain (owner), in session on 25 Dec 2026: asked "Merge the 15 green PRs? The four severity changes?", he answered "do all, keep doing things, dont wait for my approval"
recorded_by: sattyamjjain
area: scanners
status: accepted
source: 25 Dec adoption-plan order relayed by his ForMe session; the PR fix(secrets): report secrets in test files one level lower
---
In a test or fixture file (`scanners/_test_paths.py`), every AAK-SECRET-* rule but AAK-SECRET-006 and
-011, and every AAK-INDIA-PII-* rule, reports one level below the registry: CRITICAL as HIGH, HIGH as
MEDIUM, MEDIUM as LOW, LOW as INFO. Nothing is skipped. A key that `--verify-secrets` confirms live
goes back to CRITICAL wherever it sits.

Why: on the 16 pinned vendor MCP server repos, the credential and personal-number findings in test
files were test data put there on purpose, and at CRITICAL each one failed a build. Lowering them
keeps them visible without failing a build on a fixture. Whether scanners should skip test paths
altogether, or lower other rule families there too, stays an open question for Sattyam
([open questions](../open-questions.md)).
