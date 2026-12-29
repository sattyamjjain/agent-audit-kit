---
date: 2026-12-28
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: Sattyam's order of 28 Dec 2026 for five product fixes, passed on by the session lead
---
`verify-secrets` and `llm-scan` in a `.agent-audit-kit.yml` are ignored with a warning, as `probe-tls`
is, in the root config and in a file `--config` names. The command line turns them on, and so do the
`defaults` of an org policy named by `--org-policy` or `AAK_ORG_POLICY`. A policy the repository's own
`extends` names does not. This closes the call the 6 Dec 2026 ruling left open
(`2026-12-06-scanned-repo-cannot-choose-output-or-network.md`).

Why: the config can ship with the scanned repository. `verify-secrets` sends each key it finds to the
service that issued it, and `llm-scan` sends tool text to a model; only the person or platform team
running the scan may choose that. The repository also writes its own `extends`, so a policy named there is
no more the operator's than the config is.
