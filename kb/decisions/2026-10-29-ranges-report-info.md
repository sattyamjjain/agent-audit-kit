---
date: 2026-10-29
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 29 Oct 2026; PR #1136
---
A version range in a manifest is reported at the advisory's severity only when every release it admits is affected. A range that admits both affected and fixed releases gives one INFO finding, and none when a lockfile beside it resolves the package.

Why: CI should not go red on a range that may well install a fixed release.
