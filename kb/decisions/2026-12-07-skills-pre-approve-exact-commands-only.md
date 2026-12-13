---
date: 2026-12-07
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: completeness build #45 (Agent Skills), 7 Dec 2026; shipped in 0.7.0
---
The three Agent Skills (audit the project, vet before install, explain and fix) list in `allowed-tools`
the exact command lines they run, pinned to the release, never a `scan:*` style prefix. Applying a fix
is never pre-approved; the agent must ask.

Why: a prefix grant would pre-approve `--live --yes` (starting servers), `--llm-scan` and
`--verify-secrets` (network) and `--output` (writing anywhere). A skill is a trust grant, so it grants
only what it does.
