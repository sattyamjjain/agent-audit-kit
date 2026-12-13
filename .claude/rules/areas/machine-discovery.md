---
paths:
  - "agent_audit_kit/discovery.py"
  - "agent_audit_kit/surfaces.py"
  - "agent_audit_kit/scanner_surfaces.py"
  - "agent_audit_kit/fleet.py"
  - "agent_audit_kit/paths.py"
  - "agent_audit_kit/ide/**"
  - "agent_audit_kit/commands/discover.py"
  - "agent_audit_kit/commands/inventory.py"
  - "agent_audit_kit/commands/inspect_ide.py"
---
# Machine discovery: read before changing
- A client path lives once, as a `surfaces.CLIENTS` row. Discovery, the scanners, the fast path and the pre-commit hook all derive from it.
- Add a path only from the client's own docs or a confirmed install. Where its docs disagree on loading, report at full severity and state the doubt.
- Host state (launcher caches, extension folders, installed app versions) is read only under `--include-user-config` or `--machine`, never in a project scan, and never under a new flag.
- A host-version reader executes nothing and never guesses: an unreadable version is an INFO finding.
- `discover` JSON names the host and the user by default. The `--redact-identity` salt is shared with `inventory merge`; changing it breaks pairing.
- Keep the deprecated `count` and `agents` keys in `discover-v1` until 0.9.0 ships `discover-v2`.
- `--machine` reads no project: it refuses PATH, `--stdin`, `--diff`, `--sessions`, `--llm-scan` and `--probe-tls`.
- A scanner missing from `SCANNER_SURFACES` for a file kind is skipped in silence by `aak check-file`.
Full context: kb/areas/machine-discovery.md
