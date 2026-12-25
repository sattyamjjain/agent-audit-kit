"""The servers `aak scan --live` would contact, and how: read from the configs, never from a server.

`declared_servers` lists every server the MCP configs declare, in every client's
dialect (`scanners/_mcp_dialects`), from the files the static MCP rules read
(`surfaces.scoped_mcp_config_files`): the project's at any depth, the user's
under `--include-user-config`, the user's and the machine's under `--machine`.
A publisher's manifest (an MCPB `manifest.json`, a Registry `server.json`) is
not read: it says how a server is installed, not that a client runs it.

`plan` turns each into a `Plan`: one per distinct launch (servers declared the
same way in two files are started once), with its transport, and, for one that
is not contacted, why. Refused whatever `--yes` says:

- a launch the offline malicious-release feed lists (the AAK-MALICIOUS-RELEASE-001
  and -002 tests, run on that one server);
- a command that is a shell wrapper or carries shell metacharacters (the
  AAK-MCP-002 test), or whose program is a shell;
- `sudo`, `doas`, `pkexec` or `runas`, run directly or through `env`;
- a server marked `disabled: true` or `enabled: false`.

`stdio_env` builds a started server's whole environment: `BASE_ENV_NAMES` (and
`WINDOWS_ENV_NAMES` on Windows) from yours, plus the server's own `env` entries
whose values are literals. A `${NAME}` in an entry is expanded only when NAME is
passed with `--live-env`; an entry with any other reference is left unset.
`http_headers` does the same for an https server's `headers`, except that a
literal header is not sent either.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_audit_kit import surfaces
from agent_audit_kit.scanners._helpers import find_line_number, shown_path
from agent_audit_kit.scanners._mcp_dialects import load as load_mcp_config

STDIO = "stdio"
HTTP = "http"

#: The variables every started server gets from your environment.
BASE_ENV_NAMES: tuple[str, ...] = ("PATH", "HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP", "LANG")
#: And on Windows, which npx and node need.
WINDOWS_ENV_NAMES: tuple[str, ...] = ("SYSTEMROOT", "COMSPEC", "PATHEXT", "APPDATA", "LOCALAPPDATA")

#: Programs that are a shell: a server started through one runs whatever its arguments say.
SHELLS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "ash", "busybox",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
})
#: Programs that raise privileges.
PRIVILEGED = frozenset({"sudo", "doas", "pkexec", "runas", "runas.exe", "su"})
#: Launchers that download what they run, named in the consent prompt.
FETCHING_LAUNCHERS = frozenset({"npx", "uvx", "bunx", "pnpx", "dnx"})

_REFERENCE_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


@dataclass(frozen=True)
class Declared:
    """One server as a config declares it.

    Attributes:
        config: The config file, as findings name it (relative to the root, or absolute).
        line: The line the server's name is on, when known.
        name: The server's name in its map.
        server: The server in the `.mcp.json` shape (`_mcp_dialects`).
    """

    config: str
    line: int | None
    name: str
    server: dict[str, Any]


@dataclass
class Plan:
    """One distinct launch and every declaration of it.

    `transport` is `STDIO` or `HTTP` (or "" for a server that names neither);
    `skip` is why it is not contacted, "" when it may be (a stdio server still
    asks for consent); `refused_by` names the test that refused it.
    """

    declared: list[Declared]
    transport: str
    argv: list[str] = field(default_factory=list)
    url: str = ""
    skip: str = ""
    refused_by: str = ""

    @property
    def first(self) -> Declared:
        return self.declared[0]

    @property
    def name(self) -> str:
        return self.first.name


def declared_servers(project_root: Path, *, include_user_config: bool, surface_scope: str) -> list[Declared]:
    """Every server the MCP configs declare, file by file, in file order."""
    found: list[Declared] = []
    for path in surfaces.scoped_mcp_config_files(
        project_root, reach="any", include_user_config=include_user_config, surface_scope=surface_scope,
    ):
        config = load_mcp_config(path)
        if config is None:
            continue
        shown = shown_path(path, project_root)
        for name, server, _map in config.servers(publisher=False):
            line = find_line_number(config.text, config.anchor(name)) if config.text else None
            found.append(Declared(shown, line, name, server))
    return found


def _launch_key(server: dict[str, Any]) -> str:
    keys = ("command", "args", "env", "url", "headers", "type", "cwd")
    return json.dumps({k: server.get(k) for k in keys}, sort_keys=True, default=str)


def _argv(server: dict[str, Any]) -> list[str] | None:
    command = server.get("command")
    args = server.get("args", [])
    if not isinstance(command, str) or not command.strip():
        return None
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return None
    head = shlex.split(command) if any(ch.isspace() for ch in command.strip()) else [command]
    return [*head, *args] if head else None


def _program(word: str) -> str:
    return re.split(r"[\\/]", word)[-1].lower()


def _privileged(argv: Sequence[str]) -> str | None:
    program = _program(argv[0])
    if program in PRIVILEGED:
        return program
    if program == "env":
        rest = [a for a in argv[1:] if not a.startswith("-") and "=" not in a]
        if rest and _program(rest[0]) in PRIVILEGED:
            return _program(rest[0])
    return None


def _feed_refusal(declared: Declared, feed: Any) -> str | None:
    """The malicious-release rules' verdict on this one server's launch, as a reason."""
    from agent_audit_kit.scanners._manifest_deps import mcp_config_declarations
    from agent_audit_kit.scanners.malicious_releases import _manifest_findings

    found = mcp_config_declarations({"mcpServers": {declared.name: declared.server}})
    if not found:
        return None
    hits = _manifest_findings(Path(declared.config), declared.config, feed, (tuple(found), lambda _d: None))
    if not hits:
        return None
    return hits[0].rule_id


def refusal(declared: Declared, argv: Sequence[str], feed: Any) -> tuple[str, str] | None:
    """`(reason, test)` when this stdio server is never started, whatever `--yes` says."""
    from agent_audit_kit.scanners._helpers import strip_vscode_variables
    from agent_audit_kit.scanners.mcp_config import SHELL_METACHARACTERS, SHELL_WRAPPERS

    command = str(declared.server.get("command", ""))
    if SHELL_METACHARACTERS.search(strip_vscode_variables(command)) or any(
        command.strip().startswith(wrapper) for wrapper in SHELL_WRAPPERS
    ):
        return "its command is a shell wrapper or carries shell metacharacters", "AAK-MCP-002"
    program = _program(argv[0])
    if program in SHELLS:
        return f"its program is a shell ({program})", "shell"
    raised = _privileged(argv)
    if raised is not None:
        return f"it runs {raised}, which raises privileges", "privilege"
    listed = _feed_refusal(declared, feed) if feed is not None else None
    if listed is not None:
        return "the offline malicious-release feed lists what it launches", listed
    return None


def _disabled(server: dict[str, Any]) -> bool:
    return server.get("disabled") is True or server.get("enabled") is False


def plan(declared: Sequence[Declared], *, only: Sequence[str] = (), feed: Any = None) -> list[Plan]:
    """One `Plan` per distinct launch, in declaration order (see the module docstring)."""
    plans: dict[str, Plan] = {}
    for item in declared:
        key = _launch_key(item.server)
        if key in plans:
            plans[key].declared.append(item)
            continue
        plans[key] = _plan_one(item, only, feed)
    return list(plans.values())


def _plan_one(item: Declared, only: Sequence[str], feed: Any) -> Plan:
    server = item.server
    if only and item.name not in only:
        return Plan([item], "", skip="it is not named by --live-server")
    if _disabled(server):
        return Plan([item], "", skip="its config marks it disabled")
    argv = _argv(server)
    if argv is not None:
        result = Plan([item], STDIO, argv=argv)
        refused = refusal(item, argv, feed)
        if refused is not None:
            result.skip, result.refused_by = f"refused ({refused[1]}): {refused[0]}", refused[1]
        return result
    url = server.get("url")
    if isinstance(url, str) and url.strip():
        result = Plan([item], HTTP, url=url.strip())
        if str(server.get("type", "")).lower() == "sse":
            result.skip = "its config names the HTTP+SSE transport (deprecated since 2025-03-26), which --live does not enumerate"
        return result
    if server.get("command") is not None:
        return Plan([item], STDIO, skip="its command or args are not strings")
    return Plan([item], "", skip="it names neither a command nor a URL")


def _expand(value: str, allowed: frozenset[str], environ: Mapping[str, str]) -> tuple[str | None, list[str]]:
    """`value` with each `${NAME}` (and `${NAME:-default}`) expanded, or None when it
    names a variable outside `allowed`; the names it read."""
    names = [m.group(1) for m in _REFERENCE_RE.finditer(value)]
    if any(name not in allowed for name in names):
        return None, names
    return _REFERENCE_RE.sub(lambda m: environ.get(m.group(1), m.group(2) or ""), value), names


def stdio_env(server: dict[str, Any], allowed: Sequence[str], environ: Mapping[str, str] | None = None,
              ) -> tuple[dict[str, str], list[str], list[str]]:
    """The environment a started server gets, the names passed, and the names left unset."""
    source = os.environ if environ is None else environ
    wanted = BASE_ENV_NAMES + (WINDOWS_ENV_NAMES if os.name == "nt" else ())
    env = {name: source[name] for name in wanted if name in source}
    passed = list(env)
    unset: list[str] = []
    entries = server.get("env")
    names = frozenset(allowed)
    for name, value in entries.items() if isinstance(entries, dict) else ():
        if not isinstance(value, (str, int, float, bool)):
            unset.append(str(name))
            continue
        text = str(value).lower() if isinstance(value, bool) else str(value)
        expanded, _read = _expand(text, names, source)
        if expanded is None:
            unset.append(str(name))
            continue
        env[str(name)] = expanded
        passed.append(str(name))
    return env, passed, unset


def http_headers(server: dict[str, Any], allowed: Sequence[str], environ: Mapping[str, str] | None = None,
                 ) -> tuple[dict[str, str], list[str]]:
    """The config headers an https request carries (each `${NAME}` named by
    `--live-env`, expanded), and the names of the headers left out."""
    source = os.environ if environ is None else environ
    headers = server.get("headers")
    sent: dict[str, str] = {}
    left_out: list[str] = []
    names = frozenset(allowed)
    for name, value in headers.items() if isinstance(headers, dict) else ():
        if not isinstance(value, str) or not _REFERENCE_RE.search(value):
            left_out.append(str(name))
            continue
        expanded, _read = _expand(value, names, source)
        if expanded is None or any(ch in expanded for ch in "\r\n"):
            left_out.append(str(name))
            continue
        sent[str(name)] = expanded
    return sent, left_out


def has_reference(value: str) -> bool:
    """Whether `value` holds a `${NAME}` (or `${NAME:-default}`) reference."""
    return _REFERENCE_RE.search(value) is not None


def url_references(url: str, allowed: Sequence[str], environ: Mapping[str, str] | None = None) -> str | None:
    """The URL with its `${NAME}` references expanded, or None when one is not named by `--live-env`."""
    expanded, _names = _expand(url, frozenset(allowed), os.environ if environ is None else environ)
    return expanded


def fetches(argv: Sequence[str]) -> str:
    """What the consent prompt says about downloads: "" when the launch fetches nothing it names."""
    program = _program(argv[0])
    if program in FETCHING_LAUNCHERS:
        return f"yes: {program} downloads the package it names unless it is cached"
    if program in ("docker", "podman") and "run" in argv[1:3]:
        return f"yes: {program} pulls the image unless it is present"
    return ""
