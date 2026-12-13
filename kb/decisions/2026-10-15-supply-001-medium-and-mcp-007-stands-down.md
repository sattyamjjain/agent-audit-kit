---
date: 2026-10-15
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: credibility batch of 12 to 15 Oct 2026; Sattyam's order of 15 Oct
---
AAK-SUPPLY-001 (MCP server package not pinned to an exact version) is MEDIUM. AAK-MCP-007 (no version
pin in args, LOW) does not fire on a launch AAK-SUPPLY-001 already reports. The engine's stand-down
pass keys both on the same launch in the same file.

Why: the two rules reported one fact at two severities, so every unpinned `npx -y` launch counted
twice. Unpinned launches are the norm in real VS Code and Claude configs, and HIGH made that one fact
fail a large share of real files.
