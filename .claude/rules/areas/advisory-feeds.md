---
paths:
  - "agent_audit_kit/advisory_feed.py"
  - "agent_audit_kit/nvd_feed.py"
  - "agent_audit_kit/malicious_feed.py"
  - "agent_audit_kit/feed_bundle.py"
  - "agent_audit_kit/vuln_db.py"
  - "agent_audit_kit/feeds/**"
  - "agent_audit_kit/data/**"
  - "agent_audit_kit/commands/update.py"
  - "agent_audit_kit/scanners/known_vulns*.py"
  - "agent_audit_kit/scanners/malicious_*.py"
  - "agent_audit_kit/scanners/runtime_advisories.py"
  - "agent_audit_kit/scanners/host_versions.py"
  - "scripts/refresh_bundled_*.py"
  - "scripts/check_bundled_feeds.py"
---
# Advisory feeds: read before changing
- A scan never touches the network. A new fetch belongs in `aak update`, with a cap, a timeout, a cache in `AAK_HOME`, a test stub and a `scripts/network_surfaces.py` row. Repository advisories are the one exception: only the release refresh and the watcher read them.
- Shipped feed data is exactly what the source returns. Never hand-write a range, hand-edit a generated feed, or move a feed's date by hand.
- Never map an NVD record to a package from a name alone. Where OSV and NVD both cover a CVE, OSV's range wins.
- Feed files stay readable by older releases: every release's `aak update` downloads `main`'s `vuln_db.json`. Add fields; never rename or remove one.
- A KEV-listed advisory is CRITICAL, and the bundled advisory feed keeps every KEV entry ahead of its 2.5 MB cut.
- The bundled malicious-release feed never drops or changes an entry, admits packages only from malware advisories, and leaves range-only takeovers to `aak update`.
- Tests read frozen feed copies (`shipped_feeds` marks the exceptions) and never call NVD. A batch test never asserts the live bundled feed's content.
- A change to the lane, the CNA map or the budget changes what offline scans report: list what entered and what left in the PR.
Full context: kb/areas/advisory-feeds.md
