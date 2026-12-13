---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: benchmarks-and-research
status: accepted
source: completeness build item #15 (adjudication tooling), 6 Dec 2026
---
A precision study writes its decision rule into its RESULTS.md before any verdict exists, and Sattyam approves it ("rules ok") before he fills the sheet. The first import records the rule's SHA-256, and the suite fails if a word changes after that. Verdicts are given blind on sheets kept outside the repo; the import re-scans and checks evidence hashes before accepting them; Cohen's kappa covers two raters. Tooling never edits Sattyam's verdict files.

Why: a rule written after the results are seen can be fitted to them.
