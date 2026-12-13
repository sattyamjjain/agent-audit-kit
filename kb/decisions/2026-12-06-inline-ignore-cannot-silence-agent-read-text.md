---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: completeness build, Phase 1 planning, 6 Dec 2026; shipped in 0.7.0
---
An `aak-ignore: RULE-ID reason` comment cannot silence a rule that judges text an agent reads (tool
descriptions, server instructions, skills, instruction files) or a malicious-feed verdict. Those rules
accept only a waiver in `.agent-audit-kit.yml` or the baseline, which the repository owner writes. The
list is `suppression/policy.CONTENT_RULE_IDS`; a test fails when a rule id in a `CONTENT_MODULES` scanner
is missing from it. INCOMPLETE findings cannot be suppressed by anything.

Why: that text can carry its own comment. A poisoned tool description in a YAML block scalar or a
docstring, or a vendored skill, would otherwise silence the rule that judges it. Over-including a rule
costs the user a waiver; leaving one out is a bypass.
