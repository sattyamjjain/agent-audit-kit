---
date: 2026-12-19
decided_by: Sattyam Jain (owner), in the programme order of 19 Dec 2026 (item W7)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: programme order of 19 Dec 2026, W7 "MCP 2026-07-28: close the gaps, and be ready for 30 Mar 2027"
---
No rule ships for an MCP specification proposal (SEP) before the SEP is Final. A draft or a proposal
is tracked on `docs/spec/mcp-2027-03-30.md` (or the tracking page of the release that may take it up),
with its status and the date it was read, and gets a rule only once it is Final and in a released
revision. A SEP that is Final but ships as an extension (ID-JAG, SEP-990, as the Enterprise-Managed
Authorization extension) counts as Final.

Why: a draft changes between review rounds. A rule written against one reports code for not following
text that may never ship, and its title and limitation go stale with each round. DPoP (SEP-1932) and
workload identity federation (SEP-1933) were drafts on 19 Dec 2026.

Consequence: on the day a release lands, the tracking page's checklist is run: confirm each SEP is
Final, build the class-check table, and build only what is missing and statically decidable.
