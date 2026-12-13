---
date: 2026-11-12
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: re-sent work order of 12 Nov 2026; PR #1235
---
A vendor's security release is one entry in `data/runtime_advisories.json`, with its CVEs as aliases (`NODEJS-SEC-2026-11-11`, 16 CVEs), not one entry per CVE.

Why: the file keys advisories by release line, and several of the CVEs hit only the 24 and 26 lines. Per-CVE entries would report Node 22 for flaws it does not have.
