---
date: 2026-12-06
decided_by: Claude (session lead), accepting the #57 worker's proposal; plan owner action O4-1 default
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: completeness build #57, 6 Dec 2026; shipped in 0.7.0
---
MITRE ATLAS, OWASP LLM Top 10 2025, CoSAI MCP threats, NIST AI 600-1 and CSA MAESTRO ids are derived for
every rule by `rules/taxonomy_map.py` (category defaults, then OWASP ids, then explicit rows) and ship
labelled "derived". A field is "reviewed" only when a person checked that rule and that field and added
it to `REVIEWED`, which is empty today. Coverage pages print both counts.

Why: "reviewed" must mean a person checked it. Publishing machine-derived ids as reviewed would repeat
the October OWASP mistake, where ids looked authoritative and pointed at the wrong risks.
