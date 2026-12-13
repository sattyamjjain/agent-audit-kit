---
date: 2026-11-28
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: machine-discovery
status: accepted
source: work order of 28 Nov 2026; PR #1294
---
One list of MCP config locations, derived from the discovery table, is read the same way by every scanner. That
list claims the `.cursor`, `.windsurf`, `.roo` and `.kiro` `mcp.json` files and Continue's config as those
clients' MCP configs. Claude Code's `.claude/mcp.json` is left out.

Why: each scanner kept its own location list, so the same server got 7, 6 or 5 findings depending on its folder.
Claude Code's docs name only the root `.mcp.json`.
