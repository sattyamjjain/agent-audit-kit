"""The config gate: judge an agent's edit to an agent config before the host applies it.

Every assistant AAK reads now runs a command before a tool call and lets it refuse
the call. `aak hook HOST EVENT` is that command. It reads the host's JSON on stdin,
works out what the edit would leave on disk, checks the result and the file as it
is now through `commands.check_file.configured_check` (the path `aak check-file`,
the language server and `aak mcp serve` share, so there is no second detection
path), and denies the edit when it adds a finding at or above `--fail-on` (HIGH by
default). Findings already in the file are context, never a reason, so an agent can
still fix a file that has one.

- `hosts`: the hosts and events `aak hook` takes, and the hosts whose payloads are
  not yet captured from a real client (`UNVERIFIED`).
- `payloads`: each host's JSON into one `GateRequest`.
- `codex_patch`: Codex's `apply_patch` grammar, parsed and applied.
- `decide`: the decision for an edit, and for Claude Code's `ConfigChange`.
- `protect`: edits that weaken the gate itself.
- `shell`: launch and install commands, vetted against the offline feeds.
- `session`: the summary a session starts with.
- `settings`: `--fail-on`, `--on-failure`, `--shell`, the `AAK_GUARD_*` variables
  and the project's `gate:` keys, which can only tighten.
- `errors`: an internal error as a decision (fail closed unless the opt-out is set).
- `render`: each host's exact output. The gate never answers "allow": an allow
  skips the host's own approval, so an edit the gate does not deny goes through
  the host's normal permission flow.

Nothing here runs, fetches or starts anything a hook payload names: a payload is
read capped, and the files it names are read through the capped readers.
"""

from __future__ import annotations
