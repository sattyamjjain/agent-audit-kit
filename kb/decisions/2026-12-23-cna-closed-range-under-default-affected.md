---
date: 2026-12-23
decided_by: Sattyam Jain (owner), in session on 23 Dec 2026, answering the order's stop on item 2
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 23 Dec 2026, item 2 (saved in the session folder orders-2026-12-23-lookalikes); the PR fix(feeds): 28 missing MCP lookalikes and three false advisories
---
A CNA block with `defaultStatus: affected` that excludes nothing, lists no single release, and whose
every affected range read ends at a version (`lessThan` or `lessThanOrEqual`) is read as those ranges
alone (`nvd_feed.cna_ranges`). Any other shape keeps the earlier reading: the default makes every
release affected but the ones the block excludes. A range ending at `*`, or no version rows at all,
still reads as every release.

Read strictly, the CVE format makes the default cover every release the rows do not name, so this is a
judgement: a range that repeats the default would otherwise say nothing. VulnCheck writes its records
this way. Of the 942 NVD entries in the bundled feed on 22 Dec, three had the shape, and each was
reported on every release: repomix's CVE-2026-59702 (below 1.14.1, CRITICAL, so `aak scan` failed on
the current 1.19.0), `@zereight/mcp-gitlab`'s CVE-2026-61462 (below 2.1.18) and openclaw's
CVE-2026-59261 (below 2026.5.28, which GitHub's GHSA-4pqj-3c56-5fqq gives too).

Two of the three ends were found not to carry the fix (checked at each project on 23 Dec). For
repomix the fix (c748b52, 5 Jul) is first in 1.19.0, but it changes only `website/server`, which the
npm package does not ship, so the closed range hides nothing on npm. For mcp-gitlab the fix
(e2a81a0, 10 Jul) is first in tag v2.1.32 and on npm in 2.1.38 (npm has no 2.1.31 to 2.1.37), and the
project's own GHSA-7c3w-fxgh-frc7 says below 2.1.32. Sattyam chose to close the range and cover
mcp-gitlab another way in the same PR: a reviewed `repo_advisory_sources.json` row for
`@zereight/mcp-gitlab` (zereight/gitlab-mcp), so that GHSA, which neither OSV nor GitHub's global
database carries, reports 2.1.18 to 2.1.30. The other choices offered were to hold the change, or to
close the range and leave those releases as a stated gap.
