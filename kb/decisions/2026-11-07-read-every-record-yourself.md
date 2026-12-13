---
date: 2026-11-07
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: work list of 7 Nov 2026; work order of 30 Nov 2026
---
A CVE or GHSA goes into a rule or the ledger only after it is re-read that day on NVD (API), the CVE
record, OSV or GHSA. An id that does not resolve is dropped and the PR says so. Ranges, ecosystems
and fix versions come only from records Claude read itself; a work order's CVE lines are a summary,
not the source.

Why: records change overnight, and order summaries had wrong ranges in both directions (Hermes Agent
started earlier than its record; an alias claimed in one order belonged to another advisory).
