---
date: 2026-11-26
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work orders of 25 and 26 Nov 2026; PR #1288
---
The bundled malicious-release feed also takes malicious agent and MCP packages that were never clean (the agent lane): a whole name token in `AGENT_LANE_TOKENS` (`mcp`, `claude`, `agent`, `langchain`, ...), or a package AAK's pin tables name. A lane package is kept before any registry lookup, every version included. At most 50 lane packages are kept per run (`LANE_CAP`); past that the run prints `REVIEW` and leaves `checked_at` unset, so the next run takes them up. Whole tokens only: `magentic` and `reagent` are not agent names. Takeovers stay in as before.

Why: fresh installs and CI runs without `aak update` read only the bundle, and it never received @apexfdn/copilot-mcp, @guangnao/claude-cli or the MCP-named malware of 24 and 25 Nov.
