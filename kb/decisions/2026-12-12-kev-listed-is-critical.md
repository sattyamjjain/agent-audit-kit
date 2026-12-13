---
date: 2026-12-12
decided_by: Sattyam Jain (owner); the beside-a-pin call by Claude (KEV lane and main session)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 12 Dec 2026, order C; PR #1426
---
AAK reads CISA's Known Exploited Vulnerabilities catalog. A dependency or launch that matches a KEV-listed advisory is CRITICAL in AAK-KNOWN-VULN-001, -002 and -003, and the finding names CISA's added and due dates. The bundled advisory feed keeps every KEV-listed entry in every ecosystem it reads, ahead of the size cut. A KEV finding stands beside a lower-severity pin finding on the same line instead of being absorbed by it.

Why: a vite 8.3.6 lockfile gave no finding on 0.7.3, though CISA had listed CVE-2026-140097 on 11 Dec (due 14 Dec). A HIGH pin on the same line would otherwise have hidden an exploited flaw's CRITICAL.
