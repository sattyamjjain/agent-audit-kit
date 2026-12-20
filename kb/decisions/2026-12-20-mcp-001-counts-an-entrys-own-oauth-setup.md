---
date: 2026-12-20
decided_by: Claude (session lead), delegated by Sattyam Jain on 20 Dec 2026
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: session chat of 20 Dec 2026 ("for 7 you do it"), item 7a of the programme work list
---
AAK-MCP-001 counts a server entry that sets up OAuth itself as declaring a scheme, and no longer
reports it: an `oauth` object that is not empty and whose `enabled` is not `false` (Claude Code's
`clientId` and `callbackPort`, Gemini CLI's block), or a Gemini CLI `authProviderType` that is not
blank. A fixed credential header beside one stays AAK-OAUTH-011's to report.

Why: the rule asks whether the config declares how the server is reached. An entry with its own
OAuth setup tells the client the server takes OAuth, which the client runs when it connects, so it
declares that as a credential header does. The ruling as delegated named Gemini CLI; it covers
Claude Code's object too, because the rule reads every client's entries alike and nothing in either
client's documentation makes the two objects mean different things. A Gemini-only arm would report
one client's entry and not the other's identical one. AAK-OAUTH-011 already reads both (#1527).

Consequence: the change moves published figures. The State of MCP report goes to v1.10 (critical
findings 1,294 to 1,293; no config figure, grade or headline moves), and one MCP Security Index row
would move from grade B to A on the next crawl, which R4 holds
([2026-12-19-index-output-unchanged.md](2026-12-19-index-output-unchanged.md)). So the pull request
waits as a draft labelled hold until Sattyam has read the report text word for word and decided
what the Index may show.
