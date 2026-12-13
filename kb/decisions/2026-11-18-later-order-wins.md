---
date: 2026-11-18
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: domain
status: accepted
source: orders of 17 and 18 Nov 2026; restated in the headers of the 11 and 12 Dec 2026 orders
---
When two work orders disagree, the later one wins: it re-read `main` and restated the item. Items
only an earlier order carries are kept unless the later one contradicts them. Branch name, PR
split and release numbering come from the latest order. An older order's release number is
replaced by the current next release.

Why: orders are cut a day or more before they are pasted, and several can arrive together. On
18 Nov 2026 a later order replaced an earlier hand-picked list with a scheduled job, and doing
both would have undone the change.
