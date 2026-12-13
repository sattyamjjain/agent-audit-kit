---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: MASTER-PLAN R11 and R12, 6 Dec 2026; #16 JSON v1 contract; shipped in 0.7.0
---
Every document AAK defines carries `schemaVersion: "<name>-v<N>"` as a string, never an integer, with a
schema at `schema/<name>-v<N>.schema.json` (json-v1, baseline-v1, compact-v1, discover-v1, live-v1,
policy-v1, feed-bundle-v1, custom-rules-v1, evidence-v1, and the rest). External formats, the tool-pin
file (`"v": 2`) and the rule bundle are exempt.

The JSON report only grows within v1. A PR adding a key edits `schema/scan-report-v1.schema.json` in
the same change. Taxonomy keys are flat (`atlasReferences`, `owaspLlmReferences`), never a nested
object. Adding the v1 keys left SARIF byte-identical.

Why: the phase designs had used eight different version keys. Integrators need one rule to tell a
breaking change from an additive one.
