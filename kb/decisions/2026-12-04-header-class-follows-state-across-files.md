---
date: 2026-12-04
decided_by: Claude (session lead), approving the header-class lane's proposal
recorded_by: sattyamjjain
area: scanners
status: accepted
source: work order of 4 Dec 2026; PR #1309
---
AAK-MCP-HEADER-CLASS-001 follows a request header into a class-resolving sink across project files (relative
or package imports, at most two files along a chain), and through three kinds of state: a subscript store
taints its container, module-level state (a ContextVar's set and get, `global X`) carries taint, and a
`self` attribute carries between methods. It is flow-insensitive and reads the project at most three times.
The order asked only for a call-only index.

Why: joinly's own CVE code passes the header through a ContextVar and a settings object, so a call-only index
still scored 0 on it. Conditions the lead set: a negative fixture per extension, cells keyed by defining file,
stall rows, the false-positive risk stated in the limitation, joinly v0.5.4 staying silent, and a clean self-scan.
