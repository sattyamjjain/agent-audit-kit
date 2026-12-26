---
date: 2026-12-26
decided_by: the session lead, on Sattyam's delegation of 25 Dec 2026; applied by Claude (batch session)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: the lead's rulings on the 26 Dec CVE batch (#1665) and its follow-up order; the PR chore(cve): dispose 40 repository advisories of 5 to 15 December
---
A record that a lifted-cap dry run prints over a window wider than the watcher's 7 days has aged
out. The watcher will never file it, so only a batch can answer it. That backlog gets its own
batches, each started from main after the batch before it lands: first the rest of the 21-day
window, then the 60-day and 119-day windows. A batch answers such records one at a time. Each goes
into the ledger as `left to the advisory feed` only when the bundled feed carries it and a scan of a
release its range names reports it; one saved advisory page and one scratch project per package are
enough proof. A record the feed does not report is parked in the batch PR's body instead, and no
ledger text names it. The batch writes its own ledger section, such as `2026-12-26 (b)`, and never
widens a merged one.

On 26 Dec the first such batch took the rest of the 21-day window: 40 advisories that
modelcontextprotocol/servers, modelcontextprotocol/inspector and PrefectHQ/fastmcp published on
their own repositories from 5 to 15 December. All 40 were reported on their ranges and on no fixed
release. The older backlog was 66 records from 22 to 60 days back and 485 from 61 to 119 days back,
listed by window and package in that PR's body.

mcp-server-git's advisories of 5 and 25 December would each be titled `pin floor stale` against the
mcp-server-git pin. Its floor, 2026.10.28, is CVE-2026-134465's fix, which is a path check. These
advisories are about other flaws. So, as the 2026-11-11 decision says, the floor does not move, and
the feed reports these advisories instead.

Why: any id written in `CHANGELOG.cves.md` stops the watcher for good. So an id goes in only with an
answer that was measured, and an aged-out record has no other way to get one. Each CHANGELOG line is
written once, in its final wording, so a follow-up adds a section rather than rewording a merged one.
