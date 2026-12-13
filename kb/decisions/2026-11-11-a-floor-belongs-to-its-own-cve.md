---
date: 2026-11-11
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: wave #1227 (ContextForge, Dynatrace, mcp-atlassian); reaffirmed 3 Dec (HealthOmics, CKAN) and 11 Dec (Obot)
---
A rule's floor is its own CVE's fix. A new record fixed later, or of a different flaw, gets its own
rule or an `also` range instead of a floor raise. A MEDIUM record fixed above a HIGH or CRITICAL
rule's floor gets its own rule, and a CRITICAL record never joins a HIGH rule. Records fixed in the
same vendor release at the same severity join one rule.

Why: a raised floor reports releases under CVEs they do not carry, at a severity that is not theirs,
and the evidence would name the wrong record. Joining a lower-severity rule under-reports the worse
flaw.
