---
date: 2026-12-05
decided_by: Claude (PQC certificate lane)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: PQC build session of 5 Dec 2026; PR #1327
---
AAK-PQC-CERT-001 stands down on self-signed localhost certificates and on vendored root bundles. A trust store
is recognised by counting certificates per folder, not per file, and public roots are matched against a
fingerprint table built from two certifi releases. Paths that are not deployed are skipped, as the LOW LLM rules
skip them.

Why: 20 of 22 measured P-256 CA hits were that noise. The first stand-down only knew bundles of 11 or more
certificates in one file, so stores kept one root per file (Matter PAA roots, Amazon Root CA siblings) fired.
