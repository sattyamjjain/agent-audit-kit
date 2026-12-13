---
date: 2026-11-29
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 29 Nov 2026; PR #1300
---
The lane admits compound tokens: one that starts with an agent token of five or more letters, or with `mcp`, and has three or more characters after it (skilldrop, agentdock, mcpserver, claudeskills). Only the start counts, so reagent, magentic, skillet and mcpx stay out. The typosquat check runs first, so agentkpalive keeps its more specific reason.

Why: skilldrop-cli-style names passed. Widening is safe because the input is GitHub's malware advisories only: a name the rule over-reads is still confirmed malware, never a clean package, and `LANE_CAP` still bounds a run.
