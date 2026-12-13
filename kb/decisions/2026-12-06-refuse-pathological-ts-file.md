---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: completeness build session of 6 Dec 2026 (defect D14); PR #1334
---
A TypeScript or JavaScript file with hundreds of nested values is refused and reported instead of being
analysed to the end. The D14 fix also made the data-flow helper linear: the worst cases went from 17 to 20 s
of CPU to 0.02 to 0.04 s, with identical results on 193 committed files and 10,300 generated programs.

Why: a 7.3 KB file stalled a CRITICAL rule's reader for 4.7 s, growing with the sixth power of its branching.
Refusing a pathological file matches how the repo already handles oversized files, and real bundles stay far
below the cap.
