---
date: 2026-10-17
decided_by: Claude (session lead), on a reviewer's finding
recorded_by: sattyamjjain
area: scanners
status: accepted
source: taint 002/005 measurement session of 17 Oct 2026
---
AAK-TAINT-002's skip for a guarded value is straight-line: it reads the statements in order. A
path-sensitive version, which tried to follow every branch, was rejected in review and rebuilt.

Why: the reviewer found 21 shapes where the path-sensitive skip silenced a real eval of tool input, and its
cost grew exponentially with branching. The straight-line design kept all 16 measured true positives. Every
guard was mutation-checked.
