---
date: 2026-12-05
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: PQC repo track, 5 Dec 2026; PR #1327
---
A rule meant to inform, not to fail builds, is registered at INFO severity (AAK-PQC-RUNTIME-001,
AAK-PQC-JOSE-001, AAK-PQC-PROBE-001, AAK-PQC-CERT-001). It does not go in `rules/gating.py` `HELD`.

INFO findings never fail a build at any `--fail-on`, and a default scan (floor LOW) does not show them.
Compare self-scans with `--severity info` to see them.

Why: `HELD` is a temporary state for rules waiting on a precision number, and it keeps the rule's full
severity in scores and SARIF. A permanent inventory finding belongs at INFO; five INFO rules had already
set that precedent.
