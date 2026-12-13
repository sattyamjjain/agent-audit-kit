---
date: 2026-11-07
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: rule-registry
status: accepted
source: Sattyam's work list of 7 Nov 2026, item P0.2
---
No remediation recommends a date-based version for an `@modelcontextprotocol/server-*` package. Examples
use an exact SemVer pin (server-filesystem 2.2.0 since 10 Nov). The text adds that a launcher pin fixes
only the top-level package; a lockfile or image digest fixes the tree; launch arguments are part of
what was reviewed. A test enforces the first rule.

Old test fixtures pinned to 2025.1.1 stay: they test that a pin is seen, not what to recommend.

Why: AAK-MCP-007 and AAK-SUPPLY-001 told users to pin `server-filesystem@2025.1.1`, a version npm never
had. The four npm reference servers returned to SemVer on 2026-10-11 and npm deprecated every
date-style release.
