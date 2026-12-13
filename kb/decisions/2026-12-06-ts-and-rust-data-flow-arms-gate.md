---
date: 2026-12-06
decided_by: Claude (session lead); Sattyam may override
recorded_by: sattyamjjain
area: scanners
status: accepted
source: completeness build session of 6 Dec 2026; items #77 (TypeScript) and #78 (Rust)
---
The TypeScript and JavaScript data-flow arm of AAK-TAINT-001 to -005, and the Rust data-flow arms, gate
builds without a new precision sample. The four new Go rules stay held.

Why: each replaced a regex arm on the same rule ids that already gated, and on every fixture the data-flow
arm only removed false positives (the TypeScript engine was exact on all 127 fixture files). Holding them
would have loosened an existing gate.
