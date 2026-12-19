---
date: 2026-12-19
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: releases
status: accepted
source: programme order of 19 Dec 2026 (R2)
---
At most one planned release per calendar month, cut in the first week of the month. The first cut under
this ruling is on or after 5 Jan 2027.

A patch release goes out between planned cuts only for:

- (a) a security fix in AAK itself;
- (b) a disposition whose record is KEV-listed or CRITICAL;
- (c) a bug that breaks `aak scan`, the GitHub Action or installation.

Everything else merges to `main` and waits for the monthly cut. Between cuts, users get fresh feeds
through `aak update` and the Action's `update-feeds` input, as `docs/trust/versioning.md` describes. No
measure on `docs/cve-latency.md` is redefined to make the cadence look better.

Each skipped cut and each out-of-band cut is recorded with its reason. A minor release is not cut under
the programme order: a change that needs one under `docs/trust/versioning.md` is held, and the tag is
left for Sattyam.

Why: AAK shipped 130 releases between 5 Apr and 19 Dec 2026, one almost every other day. The outside
review read that as churn, and a version that changes that often tells a user nothing about what moved.

Consequence: 0.7.12 was cut on 19 Dec 2026 under (b). Its CVE-2026-155908 (Agenta) scores 9.8 under
CVSS 3.1 and is pinned at CRITICAL. The standing ownership of patch tags
([2026-12-08](2026-12-08-standing-merge-and-patch-tag-ownership.md)) now covers the monthly cut and the
three out-of-band cases only.
