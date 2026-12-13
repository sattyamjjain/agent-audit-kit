---
date: 2026-12-06
decided_by: Claude (session lead); Sattyam's confirmation requested
recorded_by: sattyamjjain
area: machine-discovery
status: accepted
source: completeness build, Phase 2 planning, 6 Dec 2026; item #39 landed 7 Dec
---
`aak discover --format json` names the host and the user by default. `--redact-identity` replaces both with
salted hashes (a fixed salt, shared with `aak inventory merge --redact-identity`) and writes home paths as
`~/...`.

Why: the inventory file stays on the machine that wrote it, and merging a fleet needs to know whose machine
each one is. Redaction is the opt-out for privacy. Sattyam was asked to confirm both the default and the
fixed salt; no answer is recorded yet.
