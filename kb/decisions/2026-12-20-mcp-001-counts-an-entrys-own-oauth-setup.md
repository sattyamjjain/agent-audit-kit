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

Consequence: the change moves published figures. The State of MCP report goes to v1.10, together
with the AAK-MCP-003 fix of the same day ([2026-12-20-aak-mcp-003-narrowed-stays-held.md](2026-12-20-aak-mcp-003-narrowed-stays-held.md)):
this change takes critical findings from 1,294 to 1,293 and moves no config figure, grade or
headline. On the MCP Security Index, one repository the 15 Dec snapshot lists in two rows, both at
grade B, sets up OAuth in its config files; re-fetched on 20 Dec, 27 of its 30 files score A under
this rule, so its rows would most likely move to A on the next crawl. R4 keeps the Index's output
unchanged ([2026-12-19-index-output-unchanged.md](2026-12-19-index-output-unchanged.md)), so this
needed Sattyam's yes: he read the report text word for word and allowed this one Index change on
21 Dec 2026 ([2026-12-21-state-of-mcp-v1-10-and-index-change.md](2026-12-21-state-of-mcp-v1-10-and-index-change.md)).
