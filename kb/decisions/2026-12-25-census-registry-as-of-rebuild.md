---
date: 2026-12-25
decided_by: Sattyam Jain (owner), asked in session on 25 Dec 2026 ("do all")
recorded_by: sattyamjjain
area: benchmarks-and-research
status: accepted
source: session of 25 Dec 2026; the 25 Dec adoption order relayed by the ForMe session; PR fix(research): scan the whole MCP Registry, correcting the census (report v2.0)
---
The State of MCP Security report's registry half is the whole official MCP Registry as it stood on the
corpus date, 2026-07-26, rebuilt with `fetch_registry.py --as-of` from a complete walk made later
(2026-12-25). It is not today's registry. The correction is report version 2.0, not 1.11, because the
corpus changed and its figures do not compare with v1.x's. The manifest is committed as the fetcher
writes it, 10.8 MB of indented JSON. "More than half" becomes "more than 2 in 5" on every current
surface, and the unposted launch drafts say once that earlier versions said 50.6%.

Why: v1.0 to v1.10's fetch stopped at a 40-page cap. The registry lists servers in name order, so the
corpus held its first 1,641 servers, which run 64.1% on AAK-MCP-001 against 39.5% for the rest of that
day's registry. Rebuilding the same date keeps the report's date and changes only the method error.
Today's registry is about six times larger, mostly hosted endpoints from bulk publishers, and would be
a new study. The rebuild cannot see servers deleted since: 45 of the 1,641, of which 19 had the
finding, so the gap does not inflate the headline.
