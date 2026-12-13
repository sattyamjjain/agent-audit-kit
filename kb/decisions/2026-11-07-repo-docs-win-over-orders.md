---
date: 2026-11-07
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: domain
status: accepted
source: work list of 7 Nov 2026; applied by the lead in the orders of 3 Dec 2026
---
Where a work order disagrees with the repo's own rules (the CLAUDE.md files, CONTRIBUTING.md,
docs/RELEASING.md, the house rules for pins and claims), the repo wins. The PR says where it
departed from the order and why, in a "Where this differs from the order" section. Examples: a
pin floor is never raised past its own CVE's fix even when an order asks; a rule id under a
reserved coverage prefix is renamed; no pin row goes on a name another project owns.

Why: orders are written fast from a fresh clone and can miss a house rule. Following one blindly
would publish a false coverage claim.
