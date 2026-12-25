---
date: 2026-12-25
decided_by: Sattyam Jain (owner), order of 25 Dec 2026 relayed by the adoption lead session; the per-release grouping and the stand-down design by Claude
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: the 25 Dec 2026 false-alarm fix order (session folder adoption-1225), "one finding per package version per file location"; the PR fix(known-vulns): one finding per release, naming every advisory
---
AAK-KNOWN-VULN-001 and -003 file one finding per release in one place, not one per advisory. A finding
stands for each affected release a lockfile resolves (at that release's first entry), a declaration, an
installed dist-info, a cached copy, or, for -003, a launch. It names every advisory that lists the release,
each with its ids, rating, KEV dates and fix, highest level first; carries the highest severity among them;
and ends with the lowest release at or above every fix that no advisory in the feed lists (the walk
`aak fix` makes), or says that no single release fixes them all and which advisory names no fix. A finding
naming one advisory reads as before. AAK-KNOWN-VULN-002 keeps its own shape (one finding per file and
advisory, in `known_vulns_launch.py`, which shares only two text helpers).

The stand-down against version pins stays per advisory: an advisory leaves the finding where another rule
reports its CVE ids (or GHSA id) on the same line of the same file at or above the level the finding
carries for it, and the finding is dropped once it names none. The engine reads the advisories off the
finding (`known_vulns.feed_group`) and writes it again from the ones left, at their highest level, so a
pinned advisory is never reported twice and never lifts the feed finding's severity.

Why: on 16 MCP server repositories scanned on 25 Dec 2026, one locked release with 21 advisories printed 21
full blocks on one line, its twin package 20 more, and one pnpm-lock.yaml entry eight; the console stayed
in severity mode and printed 41 blocks for one dependency. The per-advisory findings already shared one
SARIF `partialFingerprints` value (the line's text and the rule id), so GitHub code scanning showed them as
one alert; the grouped finding keeps that key.

Consequence: a lockfile that holds two releases of a package gets a finding at each, where the second used
to appear only as "(and 1 more affected release: ...)" on each advisory's finding, so a line no finding
pointed at before can open a new alert. Finding counts per rule fall and the score rises; no gate changes,
since the highest severity on each line is the same.
