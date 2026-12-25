---
date: 2026-12-25
decided_by: Claude (session lead), on Sattyam's delegation in session on 25 Dec 2026: asked for "the three readings for LOW-rated advisories, and whether to override the 18 Dec clause", he answered "you do it, keep doing things"
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: PR #1632, fix(feeds): report a feed advisory rated LOW at LOW
---
AAK-KNOWN-VULN-001, -002 and -003 report each advisory at the level its source gives it: CRITICAL when
CISA's KEV catalog lists it, whatever its score; else from its CVSS 3.x base score, CRITICAL from 9.0,
HIGH from 7.0, MEDIUM from 4.0 and LOW below that; else from the label that rated it, CRITICAL and HIGH
as they are, MODERATE or MEDIUM as MEDIUM, and GitHub's LOW or NVD's CVSS 4.0 LOW or NONE as LOW. An
advisory with no score and no label is MEDIUM, and so is a label-scored entry in a cache written before
0.7.11, which kept no label and cannot tell LOW from MODERATE. The feed's file still holds MEDIUM for all of these; the finding reads the
score, or the label kept beside it as `rated` (`advisory_feed.Advisory.level`).

When a pin rule and one of these rules report the same CVE on the same line of the same file, the pin's
finding stands and the advisory leaves the feed finding, if the pin's finding is at or above the level the
feed finding carries for that advisory; the feed finding is dropped once it names none
([2026-12-25-one-feed-finding-per-release](2026-12-25-one-feed-finding-per-release.md)). A LOW-rated
advisory is LOW, so a LOW pin stands it down and the flaw reports once, at LOW. The 18 Dec rule that a
MEDIUM whose advisories all score below 4.0, none KEV-listed, counts as LOW in that comparison
(`known_vulns.evidence_scores_low`) stays in the engine, though a finding these rules build no longer
needs it.

A feed finding keeps its level, and stands beside a lower pin, when its advisory has no score and no LOW
label, scores 4.0 or more (the IoTDB pin stays LOW beside the 6.5 CISA's ADP gives CVE-2026-135747), or
is KEV-listed (CRITICAL, by [2026-12-12-kev-listed-is-critical](2026-12-12-kev-listed-is-critical.md)).

The three readings:

1. A LOW label is the source's rating. An advisory rated only by GitHub's or NVD's LOW label reports at
   LOW everywhere, the stand-down included. On the shipped feed NocoDB's CVE-2026-47388, LangChain
   Redis's CVE-2026-105799 (GitHub LOW) and mcp-server-fetch's CVE-2026-134492 (NVD LOW) now stand down
   for their LOW pins, as the eight LOW pins of 18 Dec already did.
2. NVD's CVSS 4.0 NONE reports at LOW, not INFO, which the default `--severity low` floor would hide.
3. -003's launch that may fetch a fixed release, and -002's launch whose release could not be read, report
   at MEDIUM, but never above the advisory's own level: a LOW advisory stays LOW there
   (`known_vulns.at_most_medium`).

Why: GitHub's or NVD's label is the source's own rating, not the feed's guess. The 18 Dec reason for
keeping MEDIUM ("its MEDIUM is the feed's guess") holds only for a record with no score and no label,
which stays MEDIUM. Reporting such an advisory at LOW while the stand-down ranked it MEDIUM was rejected:
a LOW pin could not stand it down, so one flaw would print two LOW findings on one line, the double report
18 Dec removed, and the stand-down would rank a finding above the severity it prints, which `--fail-on` and
`--score` read. Through 0.7.16 every advisory its source rates LOW was reported at MEDIUM, the feed file's
lowest level.

Consequence: a `--severity medium` floor or a `--fail-on medium` gate no longer sees these advisories, as
it sees no LOW finding. In SARIF they are level `note` with security-severity 2.0, not `warning` and 5.0;
`partialFingerprints` is the line text and the rule id, so no alert re-keys.

Replaces [2026-12-18-low-pin-stands-down-floored-feed-finding](2026-12-18-low-pin-stands-down-floored-feed-finding.md),
which kept a record rated only by a label at MEDIUM beside a LOW pin.
