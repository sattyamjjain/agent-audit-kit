---
date: 2026-09-04
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: scripts/check_cve_deferrals.py; docs/RELEASING.md section 5
---
Every `cve-deferred` issue must name a target date. `check_cve_deferrals.py` runs in the release
gate and refuses the tag otherwise. A past date does not fail the tag; it is listed. The daily ageing
gate (`check_cve_ageing.py`) goes red the day after a target passes.

Why: the label switches the gate off, so a deferral without a date is a silent drop. Making a past
date fatal at tag time would turn every scheduling note into a blocker on an unrelated release.
