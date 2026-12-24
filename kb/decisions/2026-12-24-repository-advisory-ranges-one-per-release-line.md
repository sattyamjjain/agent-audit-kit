---
date: 2026-12-24
decided_by: Sattyam Jain (owner), order of 24 Dec 2026
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 24 Dec 2026, item 3 (saved in the session folder orders-2026-12-24); the PR fix(feeds): report ContextForge, n8n and fake coding-agent CLIs
---
A repository advisory whose ranges give one fixed release per release line is read one range per line
(`advisory_feed._by_release_line`). When two or more of its ranges for a package have no start and each
ends at a plain x.y.z release on a minor line of its own, the ends are sorted, the lowest keeps its open
start, and each later range starts at the next line after the end below it: the next major where the
two ends' majors differ (1.123.112 then 2.50.19 gives 2.0.0), else the next minor (2.49.7 then 2.50.2
gives 2.50.0). A range left empty is dropped. A range with a start is kept as read. Two ends on one
minor line, or an end with a suffix, leave every range as read.

n8n writes its advisories this way: on 23 Dec 2026 it published seven with no CVE id, five rated high,
each giving npm `n8n` as `< 1.123.112` and `< 2.50.19` (one gives `< 2.50.19` alone). Read as written,
the second range admits 1.123.112, the first range's fix, so a reviewed row for n8n would have reported
every fixed 1.x release, 17 findings on 1.123.112 instead of 7. GitHub's reviewed copies of such
advisories start the later line at its first release, and over the 102 n8n advisories of this shape
whose reviewed copy the bundle held on 24 Dec, this reading names the same plain npm releases in 94
(none as read). It is still a reading of text a maintainer wrote by hand: in five of the other eight
GitHub starts the 2.17 line at 2.17.0 where this gives 2.0.0, so it reports more releases than GitHub
does, never fewer, and GitHub starts n8n's 2.x line at 2.0.0-rc.0 where this starts at 2.0.0.

The same order added the reviewed row for npm `n8n` (n8n-io/n8n), whose advisories are the reason for
the reading. Of the rows already shipped, only two LiteLLM advisories convert differently, and both are
dropped as twins of NVD entries, so the bundled list did not change.
