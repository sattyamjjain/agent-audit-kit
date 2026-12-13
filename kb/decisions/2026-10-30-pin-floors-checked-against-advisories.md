---
date: 2026-10-30
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: work order of 30 Oct 2026; PR #1149
---
`tests/test_pin_floors_vs_advisories.py` fails when a bundled advisory lists a release at or above a
pin's floor that no row reports, unless the rule names that CVE. Floors move "the honest way": the
test fails first, then the floor moves. The watcher gains a third source, NVD records whose CNA data
names a pinned package, filed as `pin floor stale: <rule>` when the range runs past the floor.

Why: the Langflow pin stopped at 1.12.0 while IBM's records named releases through 1.12.8 (CVSS 9.8),
and nothing failed.
