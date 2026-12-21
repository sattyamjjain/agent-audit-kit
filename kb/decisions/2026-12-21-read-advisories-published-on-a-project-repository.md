---
date: 2026-12-21
decided_by: Sattyam Jain (owner), order of 21 Dec 2026
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 21 Dec 2026 (saved in the session folder orders-2026-12-21-repo-advisories); the PR that adds data/repo_advisory_sources.json
---
The CVE watcher and the bundled advisory feed read the security advisories a project publishes on
its own GitHub repository, for the packages a reviewed row of
`agent_audit_kit/data/repo_advisory_sources.json` names. The design, as ordered:

- A row is `{ecosystem, name, repo, reviewed, checked}`, added only after the package's own registry
  record names that repository, one at a time, as `cna_package_map.json`'s rows are. It started with
  six: litellm, mcp-server-git, @modelcontextprotocol/server-filesystem,
  @modelcontextprotocol/inspector, langgraph-checkpoint and open-webui.
- The watcher makes one GET per repository with the workflow's token and no call without one; a failed
  repository costs only itself. An advisory is filed under its CVE id when GitHub gives one, else its
  GHSA id, under the same dedup and caps as every other source.
- The bundled file carries the advisories as a `repo_advisories` list, written only by
  `scripts/refresh_bundled_advisories.py` with a token (without one it keeps the list it has). A row
  drops out when an OSV or NVD entry for the same package names its GHSA id or its CVE. An NVD entry
  names a GHSA id through the GitHub advisory links in its record's references (an `advisories`
  field); that part is the implementing session's call, made when GHSA-2364-6whj-g7vx, a repository
  advisory with no CVE id, stayed beside the NVD entry for the CVE whose record links it.
- `aak scan` and `aak update` make no new network call: the cache `aak update` writes has no
  `repo_advisories` key, so a scan reads the bundled list beside it.
- An AAK-KNOWN-VULN-001 finding from such a row names the GHSA id and the repository, and a pin that
  names the GHSA id in its `incident_references` stands it down as a CVE pin does.

Why: LiteLLM published 27 advisories on its repository between 16 and 18 Dec 2026, two of them
CRITICAL, with no CVE id on any. NVD holds no record without a CVE, and OSV had none of them on
21 Dec, so AAK 0.7.13 reported nothing for a project locking litellm 1.114.0, in which any virtual key
can read the proxy's credentials (GHSA-6g5v-v6mm-qqfv).
