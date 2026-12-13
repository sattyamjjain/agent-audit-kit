---
date: 2026-11-19
decided_by: Claude (session lead), building Sattyam's 18 Nov work order; Sattyam merged it on 19 Nov
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: PR #1268 ("Feed age in every report")
---
A feed is stale when its date is missing or more than 3 days old (`--max-feed-age`, default 3; 0 turns the age test off, but an unknown age is still stale). Every report names each feed's origin, age and staleness, and the console prints a line for each stale feed. `--fail-on-stale-feed` (exit 2 after the report) is opt-in. A scan still reads nothing from the network.

Why: agent-framework 1.26.2, published as malware on 18 Nov, passed a scan that read a week-old bundled feed, and nothing told the user the feed was old.
