"""What `settings_helpers` and `agent_permissions` share: the files, and the severity a key's scope gives.

Both read settings files the surface table names (`surfaces.CLIENTS`) and judge
keys whose effect depends on where they are written: a client takes some keys
only from the user's own file, ignores others there, or honours them only in an
older or deprecated mode. `surfaces.KEY_LOADED` says which, per (client, key,
scope), and `surfaces.severity_steps` turns that into the levels a finding drops:

- `yes`, `after-trust`, `unknown`: the rule's severity; an `unknown` key's
  evidence says the client's pages leave the scope unstated.
- `legacy`: one level lower, and the evidence names the clients that honour it.
- `no`: not reported; the rule's limitation says so.
- the user's own file (`--include-user-config`): one level lower, with the note
  AAK-TRUST-009 and AAK-CODEX-* use, since the user may have set it on purpose.
  The two never add up.
"""

from __future__ import annotations

from pathlib import Path

from agent_audit_kit import surfaces
from agent_audit_kit.models import Severity

#: One level below each severity; INFO stays INFO.
ONE_LOWER: dict[Severity, Severity] = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.INFO,
    Severity.INFO: Severity.INFO,
}

USER_NOTE = "this is your user config, so you may have set it on purpose"


def config_files(
    project_root: Path, reader: str, include_user_config: bool, surface_scope: str = "project",
) -> list[tuple[surfaces.Located, str]]:
    """`(file, scope)` for every settings file the table's rows say `reader` reads.

    The project's files at the fixed places the rows name (`surfaces.root_files`,
    no walk), then, under `include_user_config`, the user's; under
    `surface_scope="machine"`, the user's alone. A user file that is one of the
    project's (the scanned root is the home directory) is read once, as the
    project's.

    Args:
        project_root: The project root.
        reader: The scanner module's name, as the rows' `readers` give it.
        include_user_config: Also read the user's files.
        surface_scope: `project` or `machine` (`surfaces.scope_reach`).

    Returns:
        Each file once, with `project` or `user`.
    """
    project, user, _system = surfaces.scope_reach(include_user_config, surface_scope)
    found = [
        (loc, "project") for loc in surfaces.root_files(project_root, readers=reader, kinds=("settings",))
    ] if project else []
    if user:
        local = {loc.path.resolve() for loc, _scope in found}
        located = surfaces.host_files(kinds=("settings",), readers=reader)
        found.extend((loc, "user") for loc in located if loc.path.resolve() not in local)
    return found


def clause(key: surfaces.KeyScope, scope: str) -> str:
    """What a finding's evidence adds about where the key is honoured, `""` when nothing."""
    parts: list[str] = []
    if key.loaded == "legacy":
        parts.append(f"reported one level lower: {key.note}")
    elif key.note:
        parts.append(key.note)
    if scope != "project":
        parts.append(USER_NOTE)
    return "".join(f"; {part}" for part in parts)
