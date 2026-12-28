---
date: 2026-12-28
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: scan-and-outputs
status: accepted
source: Sattyam's order of 28 Dec 2026 for five product fixes, passed on by the session lead
---
A framework control is NOT ASSESSED when no rule mapped to it had a file to read in the scan. It is
never PASS and "Controls met" counts it as not met, so an empty folder meets 0% of every framework, not
100%. The PDF, the text report and the evidence bundle's `auditor-index.md` say the same.

A rule had a file to read when it was in the run and a scanner module that names it read at least one file
outside the ignored paths. Where that cannot be shown the report says not assessed. The total stays in the
denominator: leaving unread controls out would let a folder with one README meet 100%.

Why: a clean result is never called compliance, and a row the scanner cannot evidence says so instead of
printing a tick.
