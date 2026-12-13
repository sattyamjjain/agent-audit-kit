---
date: 2026-10-15
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: credibility batch, PR #971 merged 15 Oct 2026
---
Every rule cites OWASP's official ids (MCP Top 10 `MCPnn:2025`, Agentic `ASInn`, Skills `ASTnn`), and a
reference names the risk the rule detects, never a slot in a local numbering. 343 of the registry's 388 entries were
remapped by meaning. CVE pin rules carry MCP04 plus their flaw class. A rule no framework names gets a
reviewed waiver in `rule_lint._FRAMEWORK_WAIVERS`, never a borrowed id.

The remap was applied to the current registry by script, checked for zero mismatches, not hand-merged.

Why: 7 of the 10 MCP ids AAK used pointed at other risks, so the published OWASP coverage claimed the
wrong things. A borrowed id is worse than none: a reviewer cannot tell it is wrong.
