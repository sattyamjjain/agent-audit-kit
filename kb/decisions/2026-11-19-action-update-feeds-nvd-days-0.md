---
date: 2026-11-19
decided_by: Claude (session lead), stated in PR #1268 for Sattyam to check; Sattyam merged it as shipped
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: PR #1268; Sattyam's "merge all open prs" of 19 Nov 2026
---
The GitHub Action's `update-feeds` input defaults to `'true'` and runs `aak update --nvd-days 0` before the scan. The malicious-release and OSV advisory feeds are rebuilt that day; NVD's entries are kept from the bundled feed.

Why: a first full `aak update` took 14 minutes and 760 MB against the order's 5-minute bar, and NVD rate-limits by IP, which hosted runners share. `--nvd-days 0` took 91 seconds and loses no coverage.
