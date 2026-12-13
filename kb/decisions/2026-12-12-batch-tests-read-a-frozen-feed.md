---
date: 2026-12-12
decided_by: Claude (release session)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: 0.7.3 release PR #1424; tests/conftest.py fixture `feed_as_shipped_in_0_7_2`
---
Older CVE-batch tests that assert what the shipped advisory feed held read a saved, SHA-256-checked
copy of the feed 0.7.2 shipped, not the live bundled file. New batch tests do not assert shipped-feed
content, and each batch test checks only the rows it was written for.

Why: each batch test records what that batch measured. The 0.7.3 feed refresh broke the ones that
read the live file ("no CircleCI records offline"), and a later batch's new row broke one that
asserted an exact row set.
