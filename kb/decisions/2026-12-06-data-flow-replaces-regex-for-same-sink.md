---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: completeness build, Phase 5 planning questions settled on 6 Dec 2026
---
When the tree-sitter grammar for a language is installed, its data-flow findings replace the regex sink
findings for the same sink. A file the data-flow engine does not decide keeps the regex path. Without the
`taint` extra the regex path runs alone, and the finding's evidence says which path ran.

Why: no double reporting of one sink, and a user without the optional extra still gets the pattern findings.
