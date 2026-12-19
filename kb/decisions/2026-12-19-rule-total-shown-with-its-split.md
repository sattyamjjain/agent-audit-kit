---
date: 2026-12-19
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: counts-and-generated-pages
status: accepted
source: programme order of 19 Dec 2026 (R3)
---
Wherever the rule total appears outside a generated table, it appears with two numbers beside it: the
detection rules and the per-CVE version pins. The split is generated and guarded, never hand-written.
The rule total is never the lead claim of outward text.

Why: many of AAK's rules are version pins for single CVEs, which overlap with what dependency scanners
report. A total without its split overstates what the rules detect, and a reader who works that out
discounts every other number ([2026-12-06](2026-12-06-public-figures-generated-or-dated.md)).

Consequence: "per-CVE version pin" is defined mechanically from the registry, recorded on the
rule-registry page, and a test holds detection rules plus pins equal to `RULE_COUNT`.
