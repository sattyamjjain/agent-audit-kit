---
date: 2026-12-16
decided_by: Claude (session lead), applying the reopen condition of the 2026-12-10 ORBIT ruling
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: CVE-2026-152634 (#1464) and CVE-2026-152636, read in each schmitech/orbit-* image's server layer on 2026-12-16
---
ORBIT's 2026-12-10 ruling reopened: CVE-2026-152634 is in ORBIT's own `/mcp` endpoint, and image
tag 2.3.1 holds the fix. ORBIT numbered the release after 2.23.2 as 2.3.1, so the fixed tag sorts
below the affected 2.19.1 and no floor separates them. `_ImagePin` takes `also` ranges, as `_Pin`
does, and the rule reports the 1.x tags and 2.19.0 to 2.23.2. orbit-ollama has no fixed tag, so
its untagged and `latest` references are reported (`floating_affected`). Both records share one
CRITICAL rule: one image release fixes them.

Why: leaving a CRITICAL MCP-endpoint bypass unreported because of a numbering quirk would fail
every project that pins an affected tag; two spans state the affected tags exactly. A tag above
2.23.2 that is affected would be missed, which the limitation says.
