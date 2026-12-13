---
date: 2026-12-06
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: runtime-and-live
status: accepted
source: owner decisions of 6 Dec 2026; defect D12 of the completeness research
---
`aak proxy` is fixed properly, not labelled experimental and left, and not retired. It becomes a
working log-and-inspect proxy with no enforcement: Streamable HTTP first (shipped with the 0.7.0
build), stdio later in the same build.

Why: read from its code, the old proxy would fail with any real MCP client (one 64 KB read, raw bytes
posted upstream, no status line written back, every error swallowed). A shipped command that does
not work misleads users.
