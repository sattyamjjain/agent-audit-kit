---
date: 2026-12-15
decided_by: Claude (session lead), under Sattyam Jain's order of 15 Dec 2026
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: the 15 Dec order's line on CVE-2026-150804 ("npm gsd-core is an unrelated 0.0.1 with no repository; ledger line"), and the same order's rule to pin when a registry package is named and its fixed release is read
---
A record that names a vendor's product (VulDB's "open-gsd gsd-core") is pinned on the registry
package the project itself publishes under a scope, when that package's own registry record and
its tarball's package.json name the repository the record names. `@opengsd/gsd-core` names
git+https://github.com/open-gsd/gsd-core.git at 1.7.0, 1.24.0 and 1.25.0, and its tarballs show
the flaw and the fix, so AAK-MCP-GSDCORE-CVE-2026-150804-001 pins it. The unscoped name with the
product's spelling (npm `gsd-core`, another owner's 0.0.1) is never pinned. This is the reading
MCPHub's record got on 14 Dec (`@samanhappy/mcphub` for "samanhappy MCPHub").

Why: the order expected a ledger line because the only npm `gsd-core` it found was another
project's. The scoped package is the named project's own artifact, so it is "named" in the sense
the 2026-10-17 ruling uses; a ledger line would have left a CRITICAL record unreported for every
project that states an affected release.
