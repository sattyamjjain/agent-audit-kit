---
date: 2026-12-11
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: benchmarks-and-research
status: accepted
source: Sattyam's ask of 14 Nov 2026; ForMe brief of 11 Dec built on his behalf; his yes to merge PR #1402
---
The report headline says configs "declare no credential or recognised auth header for a remote server", word for word on the headline and the prevalence page, not "no authentication". Every number stays (1,166 of 2,303, 50.6%), the wire probe is quoted under it, and the rule's title is unchanged. A report version also changes when the description of a number is corrected (v1.7, v1.9); its "What changed" section then says no figure moved.

Why: a correct OAuth config carries no credential either, so "no authentication" overstated what AAK-MCP-001 reads. An outside newsletter piece linking the report made that point.
