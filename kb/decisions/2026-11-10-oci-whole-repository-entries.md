---
date: 2026-11-10
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: ARTEX work order of 10 Nov 2026; PR #1206
---
The malicious-release feed can list a whole image repository (`oci` entries with `all_tags`). Seed only the repositories the source article calls backdoored (two docker.io `artex` repositories), not the other publishers it names. `aak update` carries the bundled `oci` list into the rebuilt feed.

Why: attacker-owned repositories publish no digests to list.
