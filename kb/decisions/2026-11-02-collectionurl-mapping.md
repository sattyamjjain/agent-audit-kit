---
date: 2026-11-02
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 2 Nov 2026; PR #1175
---
A CNA record also maps by its `collectionURL`, after the packageURL and before reviewed rows, with no hand row: a registry's package page, or the registry root with the name in `packageName`. A page and a `packageName` that disagree map nothing ("do not guess which one is right"). Claude added the registry-root form because the CVE JSON 5 schema's own examples use it.

Why: JFrog's record of prefab-ui CVE-2026-120338 (CVSS 10.0) named its package only this way and was dropped as unmapped.
