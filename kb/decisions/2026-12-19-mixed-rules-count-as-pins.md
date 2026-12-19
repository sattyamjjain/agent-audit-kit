---
date: 2026-12-19
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: W2 of the programme order of 19 Dec 2026, defining the split R3 asks for
---
A rule counts as a per-CVE version pin when any of its arms reports a declared, locked or installed
release inside the affected range of the CVE records it cites and needs nothing else to fire. So a
rule with a version arm beside a code arm (AAK-SSRF-TOCTOU-001, AAK-MCPFRAME-001, the mcp-atlassian
table rows) is a pin, not a detection rule. Feed rules that cite no record of their own
(AAK-KNOWN-VULN-*) are detection rules.

Why: the split exists so the rule total does not overstate what the rules detect. Counting a mixed
rule as a pin can only make the detection number smaller, never larger, so the number a reader is
most likely to quote is the conservative one. The other choice would put rules that fire on a
version alone into the detection number.

Consequence: the pins number leans high and the kb page says so. The set is the four pin tables plus
`agent_audit_kit/rules/pins.py` `HAND_CODED_PINS`, and `tests/test_rule_split.py` makes a new
hand-coded version check fail until it is classified.
