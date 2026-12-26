---
date: 2026-12-26
decided_by: Claude (session lead), on false positives a public MCP server's maintainer documented, passed on by the ForMe session
recorded_by: sattyamjjain
area: scanners
status: accepted
source: the maintainer's published scan write-up (the repository is not named here), reproduced on main at 2f10a4fc4
---
The rules on what an MCP server does while it runs (`NOT_IN_TEST_FILES_RULES`: AAK-MCP-011 to -015, -017 and
-018, AAK-SSRF-001 to -005, AAK-MCP-TOOLGATE-ASYMMETRY-001) read no test or fixture file, as `_test_paths`
defines one. The secret and personal-data rules keep reading them, one level lower.

Why: a test of a server calls the server on loopback, sends it the token it expects to be masked, and lists
and calls its tools. Four of the five findings the maintainer documented were that. No test file is deployed, so
a lower severity would still be a false statement; a real key pasted in a test file is a leak, so those rules differ.

The cost, stated in each rule's limitations: a server kept under `test/`, `e2e/` or `fixtures/` is not read.

A development dependency keeps its severity. AAK-KNOWN-VULN-001 is CRITICAL on a vite release that CISA lists
as exploited: a development server runs on the developer's machine, and the lockfile does install it.
