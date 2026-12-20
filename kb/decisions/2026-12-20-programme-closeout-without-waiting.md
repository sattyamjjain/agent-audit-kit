---
date: 2026-12-20
decided_by: sattyamjjain ("Don't wait for me for anything. Let's complete everything"), with the calls below made by Claude (session lead)
recorded_by: sattyamjjain
area: releases
status: accepted
source: chat, 20 Dec 2026, after the programme batch (#1530) merged
---
On 20 Dec 2026 Sattyam told the session to stop waiting on him and finish the programme order's
remaining items. Under that go-ahead Claude did the owner-held steps it could:

- Set the GitHub About text to the rendered one (840 rules, 427 detection rules and 413 version
  pins, 16 frameworks), so the release run's description check passes again.
- Merged the two outside PRs on the good first issues, #1512 and #1513, without review comments.
  #1513 pinned the docs to 0.7.12 after 0.7.13 had shipped, so the follow-up PR moves the pins to
  0.7.13 and fixes the table line it added.
- Reworded root `CLAUDE.md`'s OWASP line, which W1's truth pass flagged: "10/10" read as full
  coverage, and ASI06 and MCP08 have gap parts.
- Ruled that 0.7.12's store jobs are rejected, not run: 0.7.13 supersedes it with two security
  fixes, and a winget PR for a superseded release only adds review work for winget's moderators.

What the go-ahead did not change, and why:

- Approving the `distribution` environment, requesting CVE ids and publishing the two 0.7.13
  advisories were refused by the session's safety check; the commands are in the programme ledger
  for Sattyam to run.
- Anything sent outside this repository in his name (the Fudan request, the F-grade notices, the
  upstream shootout PR, the auditor questions) stays his: the programme order's Section 7 forbids
  Claude sending it, and the notices and the held Index PR (#1529) wait on legal advice under R4.
- NLnet's generative-AI policy (v2.0) and both CFPs forbid or penalise AI-written text, so the
  proposal and abstracts are his to write from the fact sheets.
- Hand verdicts stay human: an adjudication file is never written by Claude.
- The next planned release still waits for 5 Jan 2027 under R2.
