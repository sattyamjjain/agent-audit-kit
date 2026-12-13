---
date: 2026-12-10
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: releases
status: accepted
source: owner runbook, item 3 (10 Dec 2026); completeness build decisions log, B7
---
The standalone binaries stay unsigned for 0.7.x. They ship with a signed checksums file and build attestations, and `docs/install.md` keeps its Gatekeeper and SmartScreen workarounds. If Mac users report friction, get an Apple Developer ID first; for Windows, apply to SignPath Foundation.

Why: signing costs money, and Azure Artifact Signing accepts individuals only from the US and Canada, so it is not open to him.
