---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: completeness build #51 accessibility review, 6 to 7 Dec 2026 (READY at 08da61ad3); shipped in 0.7.0
---
The editor extensions must never hide a finding. No AAK severity maps to Hint, which VS Code leaves out
of the Problems panel and F8. INFO, including the "scanner failed" notice, maps to Information. Even
minor cases where a finding still on disk could stay hidden were fixed before shipping. The extension
went through five accessibility review passes.

Why: for a security tool, a hidden finding reads as clean. The language server once sent INFO as Hint,
so an unfinished check looked clean to keyboard and screen-reader users.
