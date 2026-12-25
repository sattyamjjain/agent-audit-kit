---
date: 2026-12-18
decided_by: Sattyam Jain (owner); the evidence-reading design by Claude, reported to him
recorded_by: sattyamjjain
area: cve-dispositions
status: superseded-by 2026-12-25-feed-advisory-rated-low-reports-low.md
source: his yes in session on 18 Dec 2026, to "should a LOW pin replace the feed's MEDIUM finding when the record scores under 4.0, so each such flaw reports once?"; follow-up from PR #1471
---
When a pin rule and AAK-KNOWN-VULN-001, -002 or -003 report the same CVE on the same line of the same
file, the pin's finding stands and the feed's is dropped, if the pin's finding is at or above the feed
finding's severity. A feed finding at MEDIUM counts as LOW in that comparison when every advisory it
names scores below 4.0 under CVSS 3.x and none is KEV-listed, so a LOW pin stands it down and the flaw
reports once, at LOW. The engine reads the scores from the finding's evidence, where each advisory's
label ends with its rating (`known_vulns.evidence_scores_low`).

A feed finding keeps its severity, and stands beside a lower pin, when one advisory it names has no
CVSS 3.x score (unscored, or rated only by GitHub's or NVD's label, as NocoDB's CVE-2026-47388 is),
scores 4.0 or more (the IoTDB pin stays LOW beside the 6.5 CISA's ADP gives CVE-2026-135747), or is
KEV-listed (CRITICAL, by [2026-12-12-kev-listed-is-critical](2026-12-12-kev-listed-is-critical.md)).

On the 0.7.10 bundled feed this makes eight LOW pins report once: djust, mcp-atlassian,
pydantic-ai-harness, utcp-mcp, @sylphx/pdf-reader-mcp, concord-mcp, mcp-from-openapi and network-ai.

Why: the feed has no LOW level, so a record scored 3.1 or 3.7 came back MEDIUM, and mcp-atlassian
0.24.1 and concord-mcp 0.7.0 were each reported twice on one line in 0.7.10. The MEDIUM was the feed's
floor, not a judgement about the flaw. A record with no score is different: its MEDIUM is the feed's
guess, and it is kept.

Consequence: a `--severity medium` floor or `--fail-on medium` gate no longer sees such a flaw, as it
sees no LOW finding. Before, the feed's MEDIUM let it through.

Replaces [2026-10-29-pin-finding-wins-over-feed](2026-10-29-pin-finding-wins-over-feed.md), which
kept both findings for a LOW pin.
