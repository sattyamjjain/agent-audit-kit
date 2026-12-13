---
date: 2026-12-07
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: completeness build, item FC-A landed 7 Dec 2026
---
The `taint` extra requires `tree-sitter>=0.25` on Python 3.10 and later and `>=0.23` on Python 3.9, with
per-grammar caps on 3.9 (C# 0.23.1, Go below 0.24, Rust below 0.23.3) because newer grammar builds there install
but cannot load.

Why: the old floor (0.21) was below the API the code calls, and py-tree-sitter 0.23 or 0.24 on Python 3.10+ fails
to load the C#, Go, Rust and PHP grammars. A floor below the tested version fails in silence for users who
already had an old tree-sitter installed.
