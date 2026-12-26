---
date: 2026-12-26
decided_by: the session lead's 26 Dec 2026 order, on Sattyam's delegation; applied by Claude (batch session)
recorded_by: sattyamjjain
area: cve-dispositions
status: accepted
source: the 26 Dec 2026 CVE batch PR (fix/cve-batch-2026-12-26)
---
The four pins the 24 Dec batch kept out are added where the artifacts at the tags prove them:
mcp-workspace below 0.1.13 and code-review-graph below 2.4.0 (PyPI, read in the wheels), one-mcp's
`buru2020/one-mcp` image up to v1.0.13, and Google Agent Mesh's node, router and control-plane images
below v0.3.0 (read in the source at each image tag). The order said to add each only where a fixture
proves it, and otherwise to leave it and say so; every one was proved, so none was left out.

Agent Mesh's images are pinned although the October section ruled the project's first two records
out of scope. That ruling rested on the deleted images that carried those releases. The five
December records are on tags GHCR still serves (v0.1.0-rc.10 to v0.2.0), so the reason no longer
holds. Each image is pinned for the records its own `cmd/` binary carries, by the packages it
imports: the router only from v0.2.0, the console not at all.

one-mcp has no fixed release, so its pin reports `latest` and an untagged reference, as other no-fix
image pins do: Docker Hub's `latest` was the v1.0.13 digest on 2026-12-26. Once a fixed release
takes `latest`, that arm reports a fixed deployment until the pin moves, and the rule's limitation
says so.

Why: a pin needs a release a project states and code read at the affected and fixed tags. The
24 Dec batch added no rule and parked these four; reading them at the tags is what decides them.
