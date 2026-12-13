---
date: 2026-12-02
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: work order of 2 Dec 2026; PR #1304
---
AAK-AUTH-PREFIX-001 reports auth middleware that refuses requests only under a path prefix while the same file
registers routes outside it. An auth marker that sits only inside such a middleware no longer clears
AAK-MCP-HTTP-NOAUTH-SERVER-001 when an MCP route lies outside the prefix.

Why: the aiui CVE showed the vulnerable shape scoring the same as full authentication. The rule fires on the
real aiui 0.3.154 server and is silent on 0.3.155.
