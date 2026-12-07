#!/usr/bin/env python3
"""Write, or check, deploy/osquery/aak-agent-configs.conf from the per-client surface table.

The pack lists, on every machine osquery runs on, the agent config files AAK
knows (`agent_audit_kit/surfaces.py`, the table `aak discover` reads), so a
fleet that already runs osquery sees the same files without AgentAuditKit
installed:

- `agent_config_files_darwin`, `_linux`, `_windows`: path, size, mtime and SHA-256
  (osquery's `file` and `hash` tables) of each user and machine-wide row of that
  OS, every user's home matched by `%` (`/Users/%`, `/home/%`, `C:\\Users\\%`).
  Rows of the `instructions` and `memory` kinds are left out: they are text the
  user writes, not config, and their paths can name private projects.
  An anchor is expanded with its default (`APPDATA` as `<home>\\AppData\\Roaming`,
  `XDG_CONFIG_HOME` as `<home>/.config`, `CODEX_HOME` as `<home>/.codex`), since
  osquery cannot read a user's environment; a moved directory is not matched.
  `root`'s home on Linux (`/root`) is not matched either.
- `mcp_processes`: running processes whose name or command line contains `mcp`,
  case-insensitively (osquery's `LIKE`). A name match, not a judgement: it finds
  most servers a client launches and some processes that are not servers.
- `vscode_extensions`: every user's VS Code family extensions (osquery 5.11.0
  and later, which added the table; the pack's `version` keeps older osquery
  from running it).

Each file query is one `SELECT` per (client, pattern), joined with `UNION ALL`,
so each `file.path LIKE` reaches osquery's `file` table as its own constraint. A
`*` in a pattern becomes osquery's `%`; a `**` becomes `%%`, which osquery allows
only at the end of a pattern, so a pattern with one elsewhere stops the generator.

Usage:
    python scripts/gen_osquery_pack.py          # rewrite the pack
    python scripts/gen_osquery_pack.py --check  # exit 1 if it differs

Callers: `make osquery-pack` / `make osquery-pack-check`, and
tests/test_osquery_pack.py, which asserts the same equality.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from agent_audit_kit import surfaces  # noqa: E402

PACK = REPO / "deploy" / "osquery" / "aak-agent-configs.conf"

#: Kinds left out of the pack: text a user writes, whose paths can name private projects.
EXCLUDED_KINDS = frozenset({"instructions", "memory"})

#: Per OS: osquery's platform name and the pattern every user's home matches.
OSES: dict[str, tuple[str, PurePath]] = {
    "darwin": ("darwin", PurePosixPath("/Users/%")),
    "linux": ("linux", PurePosixPath("/home/%")),
    "win32": ("windows", PureWindowsPath("C:\\Users\\%")),
}

#: Seconds between runs of each query.
INTERVAL = 3600

#: The first osquery release with the `vscode_extensions` table.
VSCODE_EXTENSIONS_SINCE = "5.11.0"


def _sql_string(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def like_pattern(pattern: str, os_name: str) -> str | None:
    """A row's pattern as an osquery `file.path LIKE` pattern on `os_name`, or None where it does not apply.

    Raises:
        ValueError: The pattern has a `**` before its last segment, which osquery cannot match.
    """
    home = OSES[os_name][1]
    expanded = surfaces.expand(pattern, os_name=os_name, env={}, home=home)
    if expanded is None:
        return None
    text = str(expanded)
    sep = "\\" if os_name == "win32" else "/"
    if "**" in text and not text.endswith(sep + "**"):
        raise ValueError(f"{pattern!r}: osquery matches %% only at the end of a path")
    return text.replace("**", "%%").replace("*", "%")


def _file_query(os_name: str) -> str:
    """The `UNION ALL` of one `SELECT` per (client, pattern) of `os_name`'s user and system rows."""
    kinds: dict[tuple[str, str, str], list[str]] = {}
    for row in surfaces.rows(os_name=os_name):
        if row.scope == "project" or row.kind in EXCLUDED_KINDS:
            continue
        like = like_pattern(row.pattern, os_name)
        if like is None:
            continue
        found = kinds.setdefault((row.client, row.scope, like), [])
        if row.kind not in found:
            found.append(row.kind)
    selects = [
        f"SELECT {_sql_string(client)} AS client, {_sql_string(','.join(found))} AS kinds, "
        f"{_sql_string(scope)} AS scope, file.path AS path, file.size AS size, file.mtime AS mtime, "
        f"hash.sha256 AS sha256 FROM file JOIN hash USING (path) WHERE file.path LIKE {_sql_string(like)}"
        for (client, scope, like), found in kinds.items()
    ]
    return " UNION ALL ".join(selects) + ";"


def pack() -> dict[str, object]:
    """The pack, as osquery reads it."""
    queries: dict[str, dict[str, object]] = {}
    for os_name, (platform, _home) in OSES.items():
        queries[f"agent_config_files_{platform}"] = {
            "query": _file_query(os_name),
            "interval": INTERVAL,
            "platform": platform,
            "snapshot": True,
            "description": (
                "AgentAuditKit: path, size, mtime and SHA-256 of each AI agent client config file AAK knows "
                "on this OS, every user's and machine-wide (`aak discover --list-surfaces --all-os`). "
                "Generated by scripts/gen_osquery_pack.py."
            ),
        }
    queries["mcp_processes"] = {
        "query": (
            "SELECT pid, parent, uid, name, path, cmdline FROM processes "
            "WHERE name LIKE '%mcp%' OR cmdline LIKE '%mcp%';"
        ),
        "interval": INTERVAL,
        "snapshot": True,
        "description": (
            "AgentAuditKit: running processes whose name or command line contains mcp: most MCP servers a "
            "client launches, and some processes that are not servers."
        ),
    }
    queries["vscode_extensions"] = {
        "query": (
            "SELECT users.username AS username, vscode_extensions.name AS name, "
            "vscode_extensions.publisher AS publisher, vscode_extensions.version AS version, "
            "vscode_extensions.path AS path FROM users CROSS JOIN vscode_extensions USING (uid);"
        ),
        "interval": INTERVAL,
        "snapshot": True,
        "version": VSCODE_EXTENSIONS_SINCE,
        "description": "AgentAuditKit: every user's VS Code family extensions (osquery 5.11.0 and later).",
    }
    return {"queries": queries}


def render() -> str:
    return json.dumps(pack(), indent=2) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--check", action="store_true", help="exit 1 if the pack differs")
    args = parser.parse_args(argv)
    text = render()
    if args.check:
        current = PACK.read_text(encoding="utf-8") if PACK.is_file() else ""
        if current != text:
            print(f"{PACK.relative_to(REPO).as_posix()} is stale: run `make osquery-pack`", file=sys.stderr)
            return 1
        print(f"{PACK.relative_to(REPO).as_posix()} is current")
        return 0
    PACK.parent.mkdir(parents=True, exist_ok=True)
    PACK.write_bytes(text.encode("utf-8"))
    print(f"wrote {PACK.relative_to(REPO).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
