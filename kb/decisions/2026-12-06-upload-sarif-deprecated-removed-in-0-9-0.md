---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: completeness build D8 and MASTER-PLAN R25, 6 Dec 2026; PR #1360 (7 to 8 Dec) restored the removal version
---
The Action's `upload-sarif` input is deprecated, not made to upload. It stays as an alias of the new
`write-sarif` input (default `'true'`, which writes the SARIF file and sets `sarif-file`) and prints a
deprecation notice. The README shows the explicit `github/codeql-action/upload-sarif` step. The input
keeps working through 0.7.x and 0.8.x and is removed in 0.9.0, with the hidden `watch-cve --emit` and the
legacy `discover` keys; the removals wait in draft PR #1380.

At the 0.7.0 cut the lead wrote "removed in 0.8.0" by mistake. PR #1360 restored 0.9.0, but the
published v0.7.0 Action still prints 0.8.0.

Why: `upload-sarif` (default true) never uploaded, so users who trusted the name saw no code-scanning
results. Uploading from inside the Docker action would duplicate alerts for users who already have an
upload step. `docs/trust/versioning.md` keeps a deprecated surface working for at least two minor
releases.
