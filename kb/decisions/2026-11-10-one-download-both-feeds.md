---
date: 2026-11-10
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: malicious-feed work order of 10 Nov 2026; PR #1208
---
crates.io and Go malware join the malicious-release feed, and `aak update` downloads each OSV export once and hands every record to both feeds. Accepted trade-off: a failed download of any ecosystem fails the update, and both cached feeds stay as they were.

Why: `env-test-guard` (MAL-2026-18776) in a Cargo.lock gave no finding.
