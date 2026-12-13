---
date: 2026-11-30
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: PR #1303 (cc-connect CVE-2026-138328)
---
The pin table keeps folding a pre-release into its release triple. A fix shipped only in a beta
(cc-connect 1.5.1-beta.4) is floored at the next stable (1.5.2), and the rule's limitation and tests
state that the betas around it are reported. An affected pre-release whose release is fixed cannot be
pinned; say so.

Why: teaching `_versions.py` pre-release order would touch every pin in the table for one record.
