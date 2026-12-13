---
date: 2026-12-05
decided_by: Sattyam Jain (owner) asked for every phase; severities and scope set by the lead session
recorded_by: sattyamjjain
area: runtime-and-live
status: accepted
source: PQC research and build of 5 Dec 2026; PR #1327, released in 0.6.39
---
AAK ships post-quantum readiness as nine AAK-PQC rules at LOW or INFO, an opt-in `--probe-tls`, and a
CycloneDX 1.7 CBOM. No new category, framework or OWASP id. Only P-256 CA keys and long-lived signing
keys are treated as urgent. The probe has no config-file key.

Why: Sattyam wanted the whole plan built after the 2 Dec 2026 government statements and browser
announcements made PQC news. Hybrid key exchange mostly arrives with runtime upgrades, and no
classical break was confirmed, so higher severities would overclaim.
