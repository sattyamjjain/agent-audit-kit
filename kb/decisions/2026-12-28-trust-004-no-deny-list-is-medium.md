---
date: 2026-12-28
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: Sattyam's order of 28 Dec 2026 for five product fixes, passed on by the session lead; MEDIUM over LOW chosen by the implementing agent
---
AAK-TRUST-004 ("No deny rules defined") is MEDIUM. It was HIGH.

Why: at HIGH it failed `--ci`, the GitHub Action and pre-commit on a settings file that allows two
harmless commands and nothing else. A missing deny list grants nothing by itself; a dangerous allow
entry has its own rule (AAK-TRUST-003 for wildcards). AAK-TRUST-006 reports the same file for the same
missing list at MEDIUM, so the two now agree.
