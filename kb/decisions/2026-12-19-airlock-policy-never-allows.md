---
date: 2026-12-19
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: programme order of 19 Dec 2026, item W11 (its constraint)
---
The agent-airlock starter policy that `aak scan --airlock-policy-out` writes only refuses or tightens. It
never allows a tool or a server: `allowed_tools` is always empty, `default_deny` always true, and every
other entry is a deny (`denied_tools`, `[capability_policy] denied`, `[shell_command_policy] default =
"deny"`). No grant, no allow rule, no standing grant, no `escalate_tools`, no `enforcement` key and no
`[airlock]` table. `output/airlock_policy.verify` refuses anything else before the file is written.

Why: a tool that approves servers or tools on install would do the thing AAK warns about, the reasoning
of [the `aak integrate` ruling](2026-12-07-integrate-writes-no-mcp-allowlist.md). The user fills the
allowlist.
