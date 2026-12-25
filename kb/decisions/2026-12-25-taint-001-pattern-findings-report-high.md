---
date: 2026-12-25
decided_by: Claude (session lead), in the 25 Dec adoption-plan order relayed from Sattyam; HIGH, not MEDIUM, chosen by the fix agent; approved by Sattyam Jain (owner), in session on 25 Dec 2026: asked "Merge the 15 green PRs? The four severity changes?", he answered "do all, keep doing things, dont wait for my approval"
recorded_by: sattyamjjain
area: scanners
status: accepted
source: 25 Dec adoption-plan fix brief for AAK-TAINT-001 (ships in the next release only on Sattyam's yes)
---
An AAK-TAINT-001 finding from a regex pattern arm reports HIGH, one level below the rule's CRITICAL.
This covers the TypeScript and JavaScript arm, with or without the grammar (a file whose
registrations the data-flow engine does not recognise), and the Rust `format!` patterns. A data-flow
finding stays CRITICAL. The TypeScript and JavaScript pattern arm also no longer reports a
`child_process` call whose command is written out in full: a quoted string, a template literal with
no `${...}`, or `process.execPath`, and for `spawn` and `spawnSync` an argument list that is absent
or an array of such strings.

Why: the rule's title says a tool parameter reaches a shell. A pattern match shows only that a file
that looks like an MCP server starts a process with a value the call does not fix. On sixteen
vendors' MCP server repositories, every one of the 43 CRITICAL AAK-TAINT-001 findings came from a
pattern arm, none of them in a tool handler, and nine of the calls ran a command written out in full.
HIGH, not MEDIUM: these are still calls worth reading, and the house rule for a finding that
over-claims is to drop it one level.
