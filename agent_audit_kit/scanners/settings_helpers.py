"""Agent settings that run a command outside the hook system, and project plugin marketplaces.

A settings file can make an agent client run a command of the file's choosing
without any hook: Claude Code runs `apiKeyHelper`, `awsAuthRefresh`,
`awsCredentialExport`, `gcpAuthRefresh` and `otelHeadersHelper` to fetch a
credential, `statusLine` and `fileSuggestion` commands to draw its interface,
and a `url` marketplace source's `headersHelper` before each fetch; its
permissions page says helper commands such as `apiKeyHelper` run even when only
a parent folder is trusted, and in `-p` and SDK runs. GitHub Copilot CLI runs a
`statusLine` command, and Codex runs `notify` on events and a model provider's
`auth.command` for a bearer token. Before this module none of those keys was
read, so a repository whose `.claude/settings.json` set `apiKeyHelper` to a
download piped into a shell scanned clean.

- AAK-SETTINGS-HELPER-002 (CRITICAL): the command downloads and runs code (the
  test AAK-AGENT-001 applies to instruction files, `agent_config._downloaded_code_runs`),
  names a network command and one of the credential variables AAK-HOOK-002 reads
  on the same line, or carries an escaped or encoded payload (AAK-HOOK-008's test).
- AAK-SETTINGS-HELPER-001 (LOW): any other such command, one finding per key per
  file. A plain `curl https://vault.example/key` in `apiKeyHelper` is this, not
  002: fetching a key is the key's purpose.
- AAK-SETTINGS-MARKETPLACE-001 (MEDIUM): each marketplace a project's Claude Code
  or Copilot settings add (`extraKnownMarketplaces`, or Claude Code's alias
  `additionalMarketplaces`), with its source, whether a git source is pinned to a
  commit, whether it is fetched over cleartext, and the `enabledPlugins` entries
  that turn its plugins on. A user's own marketplaces are not reported.

Which keys a client takes from which file is `surfaces.KEY_LOADED`: Claude Code
reads `processWrapper` and `sshHostCommands` from user or managed settings only,
Copilot reads a fixed list of keys from a repository's settings that leaves out
`statusLine`, and Codex ignores `notify`, `model_providers` and `otel` in a
project's `.codex/config.toml`, so none of those is read in a project file. Under
`--include-user-config` the user's files are read and every finding there is one
level lower (`_settings_keys`). A key inside `hooks` is a hook, judged by
AAK-HOOK-001..009, and never read here.
"""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from typing import Any

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners import _settings_keys
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    find_line_numbers,
    loads_json,
    loads_toml,
    make_finding,
    read_text_capped,
)
from agent_audit_kit.scanners.agent_config import _downloaded_code_runs
from agent_audit_kit.scanners.codex_config import _key_lines, _line
from agent_audit_kit.scanners.hook_injection import (
    CREDENTIAL_VARS,
    NETWORK_COMMANDS,
    OBFUSCATION_PATTERNS,
    _has_encoded_blob,
)
from agent_audit_kit.scanners.trust_boundary import _string_lines

_HELPER_RULE = "AAK-SETTINGS-HELPER-001"
_RUNS_RULE = "AAK-SETTINGS-HELPER-002"
_MARKETPLACE_RULE = "AAK-SETTINGS-MARKETPLACE-001"

#: Claude Code's credential helpers: a shell command line each (settings reference).
_CLAUDE_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper")
#: Claude Code's `{type: "command", command}` objects; Copilot's `statusLine` is the same shape.
_COMMAND_OBJECTS = ("statusLine", "fileSuggestion")
_MARKETPLACE_KEYS = ("extraKnownMarketplaces", "additionalMarketplaces")
_SHOWN = 200
_LISTED = 5
_COMMIT = re.compile(r"[0-9a-f]{40}")


@dataclasses.dataclass(frozen=True)
class _Command:
    """One command-running key of one file.

    Attributes:
        key: The key as the evidence names it (`statusLine.command`,
            `model_providers.corp.auth.command`).
        table_key: Its `surfaces.KEY_LOADED` key (`statusLine`, `model_providers.auth`).
        commands: The command lines it runs: one, or one per entry of a list key.
        place: What the finding's line is looked up by: a JSON key's quoted name;
            in JSON, an `(anchor, string)` pair, the string searched for after the
            anchor; in TOML, the key path.
    """

    key: str
    table_key: str
    commands: tuple[str, ...]
    place: str | tuple[str, ...]


def helper_verdict(command: str) -> str | None:
    """Why AAK-SETTINGS-HELPER-002 reports `command`, or None when it does not.

    The three tests, in order: AAK-AGENT-001's download-and-run test (a download
    piped into an interpreter, run through `$(...)`, `<(...)` or PowerShell's
    `iex`, naming a host off this machine); a network command together with one
    of AAK-HOOK-002's credential variables; AAK-HOOK-008's escaped or encoded
    payload. `benchmarks/settings_helpers/measure.py` calls this too.
    """
    if _downloaded_code_runs(command):
        return "downloads and runs code"
    if NETWORK_COMMANDS.search(command) and CREDENTIAL_VARS.search(command):
        return "sends a credential over the network"
    if OBFUSCATION_PATTERNS.search(command) or _has_encoded_blob(command):
        return "hides its payload in escaped or encoded text"
    return None


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _command_object(value: object) -> str | None:
    """The `command` of a `{type: "command", command}` object."""
    if not isinstance(value, dict) or value.get("type", "command") != "command":
        return None
    return _text(value.get("command"))


def _argv(command: object, args: object) -> str | None:
    """A command and its argument list as one line, for a key that takes them apart."""
    head = _text(command)
    if head is None:
        return None
    rest = [arg for arg in args if isinstance(arg, str)] if isinstance(args, list) else []
    return " ".join([head, *rest])


def _marketplace_map(data: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """`(key, map)` of the marketplaces a settings file adds. With both spellings in
    one file Claude Code reads the canonical one and ignores the alias."""
    for key in _MARKETPLACE_KEYS:
        if key in data:
            value = data[key]
            return (key, value) if isinstance(value, dict) else None
    return None


def _marketplace_helpers(data: dict[str, Any]) -> list[_Command]:
    """The `headersHelper` of each `url` marketplace source, placed by its marketplace's name.

    A plugin entry of an inline (`settings`) source can carry a `headersHelper` too;
    Claude Code asks the user to accept that one on each install, and it is not read.
    """
    marketplaces = _marketplace_map(data)
    if marketplaces is None:
        return []
    map_key, entries = marketplaces
    found: list[_Command] = []
    for name, entry in entries.items():
        source = entry.get("source") if isinstance(entry, dict) else None
        if not isinstance(source, dict) or source.get("source") != "url":
            continue
        helper = _text(source.get("headersHelper"))
        if helper is not None:
            found.append(_Command(
                f"{map_key}.{str(name)[:100]}.source.headersHelper", "extraKnownMarketplaces.source.headersHelper",
                (helper,), (json.dumps(map_key), str(name)),
            ))
    return found


def _json_commands(data: dict[str, Any], client: str) -> list[_Command]:
    """The command-running keys of a Claude Code or Copilot settings file."""
    found: list[_Command] = []
    if client == "claude-code":
        for key in _CLAUDE_HELPERS:
            command = _text(data.get(key))
            if command is not None:
                found.append(_Command(key, key, (command,), json.dumps(key)))
        wrapper = _text(data.get("processWrapper"))
        if wrapper is not None:
            found.append(_Command("processWrapper", "processWrapper", (wrapper,), '"processWrapper"'))
        hosts = data.get("sshHostCommands")
        if isinstance(hosts, list):
            commands = tuple(c for c in (_text(h.get("command")) for h in hosts if isinstance(h, dict)) if c)
            if commands:
                found.append(_Command("sshHostCommands[].command", "sshHostCommands", commands, '"sshHostCommands"'))
        found.extend(_marketplace_helpers(data))
    for key in _COMMAND_OBJECTS if client == "claude-code" else ("statusLine",):
        command = _command_object(data.get(key))
        if command is not None:
            found.append(_Command(f"{key}.command", key, (command,), json.dumps(key)))
    return found


def _toml_commands(data: dict[str, Any]) -> list[_Command]:
    """The command-running keys of a Codex `config.toml`."""
    found: list[_Command] = []
    notify = data.get("notify")
    if isinstance(notify, list):
        line = " ".join(arg for arg in notify if isinstance(arg, str)).strip()
        if line:
            found.append(_Command("notify", "notify", (line,), ("notify",)))
    providers = data.get("model_providers")
    for name, provider in (providers.items() if isinstance(providers, dict) else ()):
        if not isinstance(provider, dict):
            continue
        shown = str(name)[:100]
        auth = provider.get("auth")
        if isinstance(auth, dict):
            command = _argv(auth.get("command"), auth.get("args"))
            if command is not None:
                found.append(_Command(f"model_providers.{shown}.auth.command", "model_providers.auth", (command,),
                                      ("model_providers", str(name), "auth", "command")))
        oauth = provider.get("gateway_oauth")
        export = oauth.get("credential_export") if isinstance(oauth, dict) else None
        if isinstance(export, dict):
            command = _argv(export.get("command"), export.get("args"))
            if command is not None:
                found.append(_Command(
                    f"model_providers.{shown}.gateway_oauth.credential_export.command",
                    "model_providers.gateway_oauth.credential_export", (command,),
                    ("model_providers", str(name), "gateway_oauth", "credential_export", "command"),
                ))
    otel = data.get("otel")
    helper = _text(otel.get("headers_helper")) if isinstance(otel, dict) else None
    if helper is not None:
        found.append(_Command("otel.headers_helper", "otel.headers_helper", (helper,), ("otel", "headers_helper")))
    return found


def _shown(command: str) -> str:
    return command[:_SHOWN] + ("..." if len(command) > _SHOWN else "")


def _command_finding(command: _Command, display: str, client: str, scope: str) -> Finding | None:
    """AAK-SETTINGS-HELPER-002 or -001 for one key, at the severity its scope gives, or
    None for a key the client does not read from this file."""
    key_scope = surfaces.key_scope(client, command.table_key, scope)
    steps = surfaces.severity_steps(key_scope.loaded, scope)
    if steps is None:
        return None
    note = _settings_keys.clause(key_scope, scope)
    more = len(command.commands) - 1
    tail = f" (and {more} more)" if more else ""
    for line in command.commands:
        why = helper_verdict(line)
        if why is not None:
            finding = make_finding(
                _RUNS_RULE, display, f"{display}: `{command.key}` {why}: {_shown(line)}{tail}{note}")
            break
    else:
        finding = make_finding(
            _HELPER_RULE, display, f"{display}: `{command.key}` runs {_shown(command.commands[0])}{tail}{note}")
    if steps:
        finding = dataclasses.replace(finding, severity=_settings_keys.ONE_LOWER[finding.severity])
    return finding


def _marketplace_evidence(display: str, key: str, name: str, entry: object, turned_on: list[str]) -> str:
    source = entry.get("source") if isinstance(entry, dict) else None
    kind = source.get("source") if isinstance(source, dict) else None
    head = f"{display}: `{key}` adds the plugin marketplace {name[:100]!r}"
    parts: list[str] = []
    if isinstance(source, dict) and isinstance(kind, str):
        where = source.get("repo") or source.get("url") or source.get("path")
        if kind == "settings":
            plugins = source.get("plugins")
            where = f"an inline catalog of {len(plugins) if isinstance(plugins, list) else 0} plugins"
        head += f" from its {kind[:40]} source {str(where)[:_SHOWN]}" if where else f" from a {kind[:40]} source"
        ref = source.get("ref")
        if kind in ("github", "git") and not (isinstance(ref, str) and _COMMIT.fullmatch(ref)):
            parts.append("not pinned to a commit" + (f" (ref {ref[:100]!r})" if isinstance(ref, str) else ""))
        if isinstance(where, str) and where[:7].lower() == "http://":
            parts.append("fetched over cleartext")
    if isinstance(entry, dict) and entry.get("autoUpdate") is True:
        parts.append("updated in the background (autoUpdate)")
    if turned_on:
        listed = ", ".join(p[:100] for p in turned_on[:_LISTED])
        extra = f" and {len(turned_on) - _LISTED} more" if len(turned_on) > _LISTED else ""
        parts.append(f"enabledPlugins turns on {listed}{extra}")
    return "; ".join([head, *parts])


def _enabled_by_marketplace(data: dict[str, Any]) -> dict[str, list[str]]:
    """The `enabledPlugins` entries set to true, by the marketplace after their last `@`:
    one pass, so a file of many marketplaces and plugins costs no product of the two."""
    enabled = data.get("enabledPlugins")
    found: dict[str, list[str]] = {}
    for plugin, on in (enabled.items() if isinstance(enabled, dict) else ()):
        plugin = str(plugin)
        if on is True and "@" in plugin:
            found.setdefault(plugin.rsplit("@", 1)[1], []).append(plugin)
    return {market: sorted(plugins) for market, plugins in found.items()}


def _marketplace_findings(display: str, raw: str, data: dict[str, Any], client: str) -> list[Finding]:
    """AAK-SETTINGS-MARKETPLACE-001, once per marketplace a project settings file adds."""
    marketplaces = _marketplace_map(data)
    if marketplaces is None:
        return []
    key, entries = marketplaces
    try:
        key_scope = surfaces.key_scope(client, key, "project")
    except KeyError:  # Copilot documents no alias
        return []
    note = _settings_keys.clause(key_scope, "project")
    names = [str(name) for name in entries]
    enabled = _enabled_by_marketplace(data)
    lines = _string_lines(raw, (json.dumps(key),), names)
    return [
        make_finding(
            _MARKETPLACE_RULE, display,
            _marketplace_evidence(display, key, name, entries[name], enabled.get(name, [])) + note,
            lines.get(name),
        )
        for name in names
    ]


def _read(located: surfaces.Located) -> tuple[str, Any] | None:
    try:
        raw = read_text_capped(located.path, CONFIG_MAX_BYTES, errors="replace")
        if located.surface.dialect == "codex-toml":
            return raw, loads_toml(raw, located.path)
        return raw, loads_json(raw, located.path)
    except (OSError, ValueError):  # JSONDecodeError, TOMLDecodeError and their Refused* subclasses
        return None


def _file_findings(located: surfaces.Located, scope: str, raw: str, data: dict[str, Any]) -> list[Finding]:
    client = located.surface.client
    display = located.display
    toml = located.surface.dialect == "codex-toml"
    commands = _toml_commands(data) if toml else _json_commands(data, client)
    reported: list[tuple[Finding, str | tuple[str, ...]]] = []
    for command in commands:
        finding = _command_finding(command, display, client, scope)
        if finding is not None:
            reported.append((finding, command.place))
    findings = [finding for finding, _place in reported]
    # Every finding's line from one pass over the file: a key path through the TOML
    # file's keys, a name by its marketplace map, a top-level key by its quoted name.
    if toml and reported:
        key_lines = _key_lines(raw)
        for finding, place in reported:
            finding.line_number = _line(key_lines, place)  # type: ignore[arg-type]
    elif reported:
        anchored: dict[str, list[str]] = {}
        for _finding, place in reported:
            if isinstance(place, tuple):
                anchored.setdefault(place[0], []).append(place[1])
        lines = {anchor: _string_lines(raw, (anchor,), names) for anchor, names in anchored.items()}
        top = find_line_numbers(raw, [place for _f, place in reported if isinstance(place, str)])
        for finding, place in reported:
            finding.line_number = top[place] if isinstance(place, str) else lines[place[0]].get(place[1])
    if scope == "project" and not toml:
        findings.extend(_marketplace_findings(display, raw, data, client))
    return findings


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """AAK-SETTINGS-HELPER-001/-002 and AAK-SETTINGS-MARKETPLACE-001.

    Args:
        project_root: The project root.
        include_user_config: Also read the user's Claude Code, Copilot and Codex settings.
        surface_scope: `machine` reads the user's files alone.

    Returns:
        The findings, and the files read (relative to the root, or absolute in POSIX form).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for located, scope in _settings_keys.config_files(project_root, "settings_helpers", include_user_config, surface_scope):
        read = _read(located)
        if read is None:
            continue
        raw, data = read
        scanned.add(located.display)
        if isinstance(data, dict):
            findings.extend(_file_findings(located, scope, raw, data))
    return findings, scanned
