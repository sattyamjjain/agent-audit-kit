---
date: 2026-11-07
decided_by: Claude (session lead), reported to Sattyam
recorded_by: sattyamjjain
area: advisory-feeds
status: superseded-by 2026-11-10-one-download-both-feeds.md
source: crates.io work order of 7 Nov 2026
---
crates.io joins the advisory feed through its own download; the malicious-release feed's `refresh()` stays untouched.

Why: the malicious feed's tests and counts must not change by accident.
