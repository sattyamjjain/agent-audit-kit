---
date: 2026-10-29
decided_by: Sattyam Jain (owner); the engine-level design by Claude, reported to him
recorded_by: sattyamjjain
area: cve-dispositions
status: superseded-by 2026-12-18-low-pin-stands-down-floored-feed-finding.md
source: work order of 29 Oct 2026; PR #1136; engine.py stand-down pass
---
When a pin rule and AAK-KNOWN-VULN-001 report the same CVE for the same package, the pin's finding
stands and the feed's is dropped. As built, the comparison is per CVE, file and line, and only when
the pin's finding is at or above the feed finding's severity. A LOW pin and a MEDIUM feed finding both
report, and a KEV-listed (CRITICAL) feed finding stands beside a HIGH pin.

Why: one flaw should be reported once, and a pin is a judgement someone read the advisory for. An
import-time list of pinned CVEs would have hidden feed findings in files no pin reads.
