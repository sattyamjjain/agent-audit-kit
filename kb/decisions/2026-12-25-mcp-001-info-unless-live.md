---
date: 2026-12-25
decided_by: Claude (mcp001-draft agent) proposed it in draft PR #1619; approved by Sattyam Jain (owner), in session on 25 Dec 2026: asked "#1619 together with #1529?", he answered "do all, keep doing things, dont wait for my approval"
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: 25 Dec adoption-plan order, decision 2, relayed by the team lead; the PR feat(rules): AAK-MCP-001 is INFO unless --live gets in anonymously
---
AAK-MCP-001 (a remote MCP server whose config declares no credential or recognised auth header) is
INFO from the config alone. It is CRITICAL only when `aak scan --live`, in the same run, lists that
server without sending a credential: no config header went out, the URL holds no `${NAME}`
reference and no credential the evidence redactor recognises, and the server answered the handshake
and each list it offers. A server that answers `--live` with 401 or 403 stays INFO. The title, the
rule id and the fingerprints do not change.

Why: a server that follows the MCP authorization specification declares no credential in the config
either; it answers an anonymous client with 401 and the client runs OAuth. The config cannot tell
it from an open server, and at CRITICAL the rule failed a default scan, the config gate and the
GitHub Action on every such server. Only a live listing shows a server is open.

It moves published figures: the State of MCP report goes to version 2.1 (configs with a critical
finding and the grades move; the 40.9% headline does not), the benign FP slice loses its one
HIGH/CRITICAL finding, and the MCP Security Index grades move on its next run from main. The report
v2.1 wording still waits on Sattyam's word-by-word yes before merge, as the order keeps census and
Index wording his.
