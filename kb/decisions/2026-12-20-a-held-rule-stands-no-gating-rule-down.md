---
date: 2026-12-20
decided_by: Claude Opus 5.5 (session lead), on the coordinator session's instruction for item 6
recorded_by: sattyamjjain
area: scanners
status: accepted
source: chat, 20 Dec 2026, item 6 follow-up; closes the open question raised with the AAK-MCP-003 hold
---
A finding of a rule that fails no build (in `HELD` in `agent_audit_kit/rules/gating.py`, or a custom rule
with `gating: false`) never stands down a finding of a rule that does. Each stand-down pass in
`engine.py` measures a gating finding against gating coverers alone (`engine._Cover`); a held finding is
still measured against every coverer, so two held findings on one fact still report once.

- The case that raised it: holding AAK-MCP-003 left AAK-SECRET-007 standing down on the same env literal,
  so the literal in `.cursor/mcp.json` or `.vscode/mcp.json` had no finding that could fail a build. Now
  AAK-SECRET-007 keeps its MEDIUM finding there while AAK-MCP-003 is held, and `--fail-on medium` fails.
- The cost is a second finding on one literal while the hold lasts, the duplicate the 2026-12-09 pass
  removed. It goes away when AAK-MCP-003 gates again; the tests follow `gates_build("AAK-MCP-003")`.
- Measured before merging: the State of MCP results, the FP benchmark and its instruction slice, and the
  per-file findings on the 748 crawled configs the Index's scan reads as `.mcp.json` were unchanged
  (AAK-SECRET-007 does not read a root `.mcp.json`).

It refines 2026-12-09-secret-007-stands-down-for-mcp-003.md and answers the open point in
2026-12-20-aak-mcp-003-held-below-its-real-config-bar.md; neither is superseded.

Why: holding a rule is meant to stop it failing builds, not to stop other rules failing them. A stand-down
pass exists to report one fact once; it was never meant to move a fact out of the gate.
