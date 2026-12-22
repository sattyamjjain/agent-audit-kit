---
date: 2026-12-21
decided_by: Claude (session lead), under the 21 Dec 2026 work order's "Release, your call"
recorded_by: sattyamjjain
area: releases
status: accepted
source: work order of 21 Dec 2026 (saved in the session folder orders-2026-12-21-repo-advisories); the 0.7.14 release PR
---
The monthly cadence's out-of-band case (b) covers an advisory disposition as well as a CVE one: a
record that is KEV-listed or CRITICAL counts whether or not it carries a CVE id.
`docs/trust/versioning.md` says "a CVE or advisory disposition", and `docs/RELEASING.md` says the
same.

0.7.14 goes out under it, on 22 Dec 2026. It ships two CRITICAL advisories LiteLLM published on its
own repository with no CVE id (GHSA-6g5v-v6mm-qqfv, CVSS 3.1 9.9, and GHSA-pr9m-xfj5-j534, 9.8),
reported by AAK-MCP-LITELLM-PROXY-ADVISORIES-2026-12-001 at CRITICAL (#1570), and Logfire's
CVE-2026-156489, CVSS 4.0 9.2, pinned at CRITICAL by AAK-MCP-LOGFIRE-CVE-2026-156489-001 (#1571).

Why: the order left the call to the session. It asked for the versioning page to say "advisory" if
the advisories counted. Until a release ships, users get neither the pins nor the repository
advisories: a pin is code, and `aak update` makes no call for repository advisories, so a scan reads
them only from the list a release bundles. On 21 Dec OSV held nothing for litellm 1.114.0. Without
this release, both CRITICAL records would wait for the January cut, on or after 5 Jan 2027.
