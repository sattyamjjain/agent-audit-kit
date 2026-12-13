---
date: 2026-12-06
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: completeness build planning of 6 Dec 2026 (defect D17)
---
A Rust `unsafe` block alone no longer fires AAK-TAINT-002 (eval or exec of input). The blanket arm was dropped.
Rust instead gets handler-aware sinks: `libc::system`, `popen` and `Command` built from a tool's arguments.
Nothing else replaces the blanket arm.

Why: every `unsafe` block fired a CRITICAL, whatever it did. That is a proximity guess, not a flow.
