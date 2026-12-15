---
date: 2026-12-15
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: Sattyam's work order of 15 Dec 2026 on CVE-2026-115487 ("Build the class (a tool whose declared auth the running server ignores), then the pin.")
---
A record whose flaw is that the server ignores what a config declares gets a rule that reads the
config, beside the version pin. MCP Toolbox before 1.15.0 never checked `authRequired` on 25 tool
types, so AAK-MCP-TOOLBOX-AUTHREQ-001 reads Toolbox tool files and reports such a tool, and
AAK-MCP-TOOLBOX-CVE-2026-115487-001 reports the release.

Three readings come with it, from the same order:

- The severity follows the release the project states: CRITICAL from 0.26.0 below 1.15.0, no
  finding at or above 1.15.0, HIGH when no release is stated anywhere, with the evidence saying so.
- A source with `useClientOAuth: true` is not reported: the tool then runs with the caller's own
  Google token. A file only `--stdio` launches name is not reported: no listener, one caller.
- Only the file shapes the server's own parsers accept are read (v0.26.0 and v1.14.0).

Why: on 0.7.6 a `.mcp.json` starting `@toolbox-sdk/server@1.14.0` with such a tool got only
AAK-MCP-005 and AAK-MCP-TOOLBOX-HOSTS-001, and a lockfile at 1.14.0 nothing about the version.
