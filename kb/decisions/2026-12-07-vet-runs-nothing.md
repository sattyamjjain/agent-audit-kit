---
date: 2026-12-07
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: runtime-and-live
status: accepted
source: build item #44 (`aak mcp serve` and `aak vet`)
---
`aak vet` never runs the command it judges, reads no network (the server-card fetch is off while it
runs), never imports `agent_audit_kit.live`, and applies no suppressions. It turns the request into
synthetic manifest files and runs the ordinary scanners on them. "ok" means no entry in the offline
feeds, never proof of safety.

Why: vetting happens before the user trusts the package, so running or fetching anything would be the
very risk it checks for. A directory under review must not be able to waive its own findings.
