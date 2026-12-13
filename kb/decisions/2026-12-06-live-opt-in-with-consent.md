---
date: 2026-12-06
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: runtime-and-live
status: accepted
source: owner decisions of 6 Dec 2026 on the completeness research; built in #40
---
`aak scan --live` is opt-in. It asks before starting each server, `--yes` answers for CI and works only
with `--live`, every server's command line is printed before it starts, and it only lists: it never
calls a tool, reads a resource or gets a prompt.

Why: starting an MCP server runs third-party code, which breaks AAK's "no code runs" promise unless
the user consents to each one. Live enumeration was still a gap: 6 of 11 head-on open-source scanners
do it.
