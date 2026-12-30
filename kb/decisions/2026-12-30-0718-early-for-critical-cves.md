---
date: 2026-12-30
decided_by: Sattyam
recorded_by: sattyamjjain
area: releases
status: accepted
source: his "yes" on 30 Dec 2026 to the session's question whether to release 0.7.18 now instead of waiting for the January release
---
0.7.18 goes out on 30 December, not in the planned cut on or after 5 January 2027. It falls under the
cadence's case (b), CRITICAL records: CVE-2026-82515 (`@pulumi/mcp-server`) and CVE-2026-81735
(`@agent-infra/mcp-server-commands` and `@agent-infra/mcp-server-filesystem`). Everything already on
`main` ships with it.

Why: the agent-infra warning is a rule, so `aak update` cannot bring it. Only a release does.
