---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: completeness build session of 6 to 7 Dec 2026
---
Whoever integrates branches loads the scanner registry strictly (`run_scan(strict_loading=True)`) after every
cherry-pick or merge, so a scanner that no longer imports fails loudly.

Why: outside strict mode the engine skips a scanner that fails to import. Item #84 imported a helper that #29
had moved, and the build stack ran without that scanner, the registered count quietly falling to 130.
