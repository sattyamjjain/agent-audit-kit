---
date: 2026-12-26
decided_by: the session lead, on Sattyam's delegation of 25 Dec 2026; applied by Claude (batch session)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: the lead's brief for the 60-day backlog batch; the PR chore(cve): dispose 61 aged-out records of 28 October to 4 December
---
A backlog batch parks a record the advisory feed does not report in its PR body, with no ledger
text. The record is past the watcher's 7-day window, so the watcher will never file it: it stays
unanswered in the ledger until a later batch, feed refresh or pin can answer it. One kind of record
is the exception: keyword noise. That is a record whose product is not an agent, MCP or LLM
component and whose package no pin table carries, such as the Linux kernel, Kong or a WordPress
plugin. Such a record may go in the ledger as out of scope, under a `(not filed)` heading, one row
each with the reason.

The 60-day batch used it for two WordPress plugins the watcher's keyword search found, Dokan
(CVE-2026-119220) and AI Puffer (CVE-2026-130121). Both name MCP, but a plugin's version is in
nothing AAK reads, as the first 26 Dec batch ruled for MCP Server for WordPress. The five records
the feed does not report stayed parked: each is about a product's own MCP tools or endpoints, so
none is keyword noise.

Why: a parked record stays unanswered in the ledger until a later batch, feed refresh or pin can
answer it. Keyword noise has nothing that could, so parking it only carries it from batch to batch.
