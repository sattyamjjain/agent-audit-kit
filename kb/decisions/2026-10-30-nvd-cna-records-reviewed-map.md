---
date: 2026-10-30
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 30 Oct 2026; PR #1149 (0.6.30)
---
The advisory feed also reads NVD's records of a CNA's own version data, for CVEs OSV has no package record of. A record maps to a package only by its packageURL or a reviewed row of `data/cna_package_map.json`: "Never guess a mapping from a name alone." Unmapped records are counted and dropped, and `aak update` prints how many. When OSV and NVD both cover a CVE for a package, OSV's ranges win.

Why: CVEs whose only machine-readable range was the CNA's (IBM's Langflow OSS bulletin, npm `open`) never reached AAK-KNOWN-VULN-001, so a langflow 1.12.8 lockfile passed every rule.
