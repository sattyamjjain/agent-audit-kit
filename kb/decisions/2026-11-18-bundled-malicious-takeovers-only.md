---
date: 2026-11-18
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: superseded-by 2026-11-26-agent-lane-in-bundle.md
source: work order of 18 Nov 2026; PR #1268
---
The bundled malicious-release feed holds only takeovers of established packages (the litellm, axios, @ethersphere/bee-js shape), kept current by a scheduled job instead of hand-adding. Brand-new typosquats stay out; the full OSV list `aak update` builds has them.

Why: to make the hand-picked rule "a job instead of a memory".
