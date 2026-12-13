---
date: 2026-10-29
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 29 Oct 2026; PR #1136 (0.6.29)
---
Close the missing-advisory gap by keeping OSV's non-`MAL-` records from the download `aak update` already makes and matching them offline (AAK-KNOWN-VULN-001). "No new pins" for it. Version matching reuses the malicious feed's comparators ("do not write a second comparator").

Why: on 0.6.28 four CRITICAL advisories (vLLM, MLflow, OpenHands SDK) passed every rule, because a scan knew a vulnerable release only through a hand-written pin.
