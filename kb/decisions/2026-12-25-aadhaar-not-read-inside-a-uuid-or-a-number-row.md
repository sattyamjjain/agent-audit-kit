---
date: 2026-12-25
decided_by: Claude (session lead), fix order of 25 Dec 2026 for false CRITICAL findings on vendor MCP server repos
recorded_by: sattyamjjain
area: scanners
status: accepted
source: fix order of 25 Dec 2026 (session folder adoption-1225); the PR fix(india-pii): read no UUID or number row as an Aadhaar number
---
AAK-INDIA-PII-001 reads no 12-digit run that shares a character with a UUID (8-4-4-4-12 hex digits,
either case, braced or not) as an Aadhaar number, and no run grouped by spaces or hyphens that another
number joins through a space or a hyphen, before or after it. A bare 12-digit run is one number, so a
number beside it changes nothing; it still needs an Aadhaar or UID cue. An Aadhaar number written into a
UUID or into such a row is missed, and the limitation says so.

Why: on the pinned set of 16 official vendor MCP server repos, 0.7.16 reported 26 CRITICAL findings
under this rule and every one was wrong. 25 were UUIDs whose groups read as a grouped Aadhaar number
(the middle three groups, or the first two joined by one hyphen); one was three fields of a
`/proc/<pid>/stat` test string. The rule fails a build at CRITICAL, so each one failed a build: 23 sat
in test files, two in an example inside a generated source file and one in a doc. The other five India PII patterns cannot match inside a UUID, and a fuzz of random UUIDs
found none that did.
