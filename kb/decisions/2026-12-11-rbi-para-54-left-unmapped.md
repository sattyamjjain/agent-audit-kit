---
date: 2026-12-11
decided_by: Claude (build agent); Sattyam approved the merge of #1409
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: RBI MRM para 55 build, PR #1409, merged 11 Dec 2026
---
The `rbi-mrm-2026` framework maps para 55(i) to AAK-AIACT50-001 and AAK-CUSTOMER-AI-001, and 55(ii) to
AAK-CUSTOMER-AI-002. Para 54 (cyber controls: scope of usage, action limits, access review) is not
mapped. The reasoning is a comment beside the table. HEALTHCARE-AI-004, HEALTHCARE-AI-005 and ADMT-004
were left out of para 55 too.

Why: no rule reads scope of usage or an access review. A row built from a handful of related rules
would print PASS for a project whose gap sits in a rule the row does not list. Choosing rules for
para 54 needs its own review.
