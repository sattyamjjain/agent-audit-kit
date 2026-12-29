---
date: 2026-12-29
decided_by: Claude Opus 5.6 (session lead), under Sattyam's yes of 29 Dec 2026 to fixing the missed detections
recorded_by: sattyamjjain
area: scanners
status: accepted
source: AAK session chat, 29 Dec 2026; counts in `agent_audit_kit/scanners/_py_sql_format.py`
---
AAK-TAINT-005 reports a Python tool's parameter built into a SQL statement at MEDIUM. A caller's whole query
stays HIGH.

The bar and the plan were written before the search: 80% on a fresh sample, one finding per repository, servers
written to be vulnerable left out. It was right in 5 of 8 (62.5%, Wilson 95% interval 30.6% to 86.3%). The sample
is small, so it does not prove the true figure is under 80%, but it does not show the bar is met.

Why: a finding that fails builds needs measured precision, and leaving the arm out would keep the most common
shape of SQL injection unreported. At MEDIUM a reader sees it and no default gate fails.

To raise it to HIGH, follow the value into a function in the same file that raises when it is not in a list, then
measure on a sample that change was not tuned on.
