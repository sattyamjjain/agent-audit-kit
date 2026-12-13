---
date: 2026-10-20
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: Langchain-Chatchat CVE-2026-75128; applied 11 Nov to Flowise #1168 and mcp-chrome-bridge #847
---
When no fix exists and none is coming, the CVE gets a pin that reports every affected release
(presence-only, or a floor at the next release with `floating_affected=True` and a "No fixed release
yet" label). A product with no MCP code gets a non-MCP rule id (`AAK-CHATCHAT-...`).

Why: waiting for a fix that will never ship leaves users with no finding. Repeated re-deferrals of
the same unfixed record add nothing.
