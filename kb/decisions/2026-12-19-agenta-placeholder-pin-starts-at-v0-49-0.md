---
date: 2026-12-19
decided_by: Claude (session lead), departing from the 19 Dec work order's item 1e
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: 19 Dec work order, item 1e; GHSA-8vcf-qp96-h3cw; Agenta-AI/agenta tags v0.45.3 to v0.133.2
---
AAK-AGENTA-CVE-2026-155908-001 reports `ghcr.io/agenta-ai/agenta-api` from v0.49.0, not from
v0.78.0, the first tag with the `or "replace-me"` fallback that the order named as the start.

Why: the advisory counts two cases, a key left unset and a key "set to the replace-me placeholder
shipped in the self-hosting example env files". v0.49.0 is the first tag whose example env files
ship `AGENTA_AUTH_KEY=replace-me`, and its API already compared the `Access` key to
`AGENTA_AUTH_KEY` on the admin routes, so a deployment copied from that example has the flaw. The
fallback from v0.78.0 adds the unset case. v0.45.3 shipped `change-me`, a value the record does not
name, and v0.47.0 and v0.48.0 ship no key line, so the range stops at v0.49.0. This follows the
range rule that a range starts where the vulnerable feature first ships.
