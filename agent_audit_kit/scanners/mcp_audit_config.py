"""AAK-MCP-AUDIT-002 and AAK-TELEMETRY-OFF-001: launch settings that switch telemetry off.

OWASP MCP08 (Lack of Audit and Telemetry) is about the record an operator relies on
to reconstruct what an agent did. Two committed settings remove it without touching
any code:

* An MCP client config whose server `env` sets `OTEL_SDK_DISABLED` to `true`, or sets
  every OpenTelemetry exporter it names (`OTEL_TRACES_EXPORTER`,
  `OTEL_METRICS_EXPORTER`, `OTEL_LOGS_EXPORTER`) to `none` (AAK-MCP-AUDIT-002, LOW).
  The OpenTelemetry specification reads a boolean variable as true only for the
  string `true` in any case ("Configuration options as environment variables"), so
  `OTEL_SDK_DISABLED=1` disables nothing and is not reported. An exporter set to
  `none` beside another left on is not reported either: that signal still flows.
* A project's `.claude/settings.json` whose `env` sets `CLAUDE_CODE_ENABLE_TELEMETRY`
  off, or any of the three exporters to `none` (AAK-TELEMETRY-OFF-001, MEDIUM).
  Claude Code applies project settings over user settings, so the repository turns
  off, for everyone who opens it, the export an organisation set up at user scope.
  An off value is one `trust_boundary._reads_as_on` reads as off (`0`, `false`,
  `no`, `off`), the reader AAK-TRUST-010 uses for the same `env`. AAK-TRUST-010
  itself does not fire on these names: none holds one of its guard words.

The MCP configs are the ones AAK-TRANSPORT-001 reads (`transport_security`'s
finder), each server read as its client reads it through `_mcp_dialects.load`. The settings file is the `.claude/settings.json` row of
`surfaces.CLIENTS` that names this module.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    loads_json,
    make_finding,
    read_text_capped,
    relative_posix,
)
from agent_audit_kit.scanners._mcp_dialects import load
from agent_audit_kit.scanners.transport_security import _find_mcp_configs
from agent_audit_kit.scanners.trust_boundary import _reads_as_on, _string_lines

SERVER_RULE = "AAK-MCP-AUDIT-002"
SETTINGS_RULE = "AAK-TELEMETRY-OFF-001"

_SDK_DISABLED = "OTEL_SDK_DISABLED"
_EXPORTERS = ("OTEL_TRACES_EXPORTER", "OTEL_METRICS_EXPORTER", "OTEL_LOGS_EXPORTER")
_CLAUDE_TELEMETRY = "CLAUDE_CODE_ENABLE_TELEMETRY"
_MAX_TEXT = 1_000_000
#: This module's name on the `surfaces.CLIENTS` rows it reads.
_READER = "mcp_audit_config"


def _shown(value: object) -> str:
    return value if isinstance(value, str) else json.dumps(value)


def _sdk_disabled(value: object) -> bool:
    """`OTEL_SDK_DISABLED` as the OpenTelemetry specification reads it: true only for `true`."""
    if isinstance(value, bool):
        return value
    return isinstance(value, str) and value.strip().lower() == "true"


def _exports_nothing(value: object) -> bool:
    return isinstance(value, str) and value.strip().lower() == "none"


def _server_telemetry_off(env: dict[Any, Any]) -> str | None:
    """What of a server's OpenTelemetry export its launch `env` switches off, as evidence."""
    if _sdk_disabled(env.get(_SDK_DISABLED)):
        return f"{_SDK_DISABLED}={_shown(env[_SDK_DISABLED])}: the OpenTelemetry SDK exports nothing"
    named = [name for name in _EXPORTERS if name in env]
    if named and all(_exports_nothing(env[name]) for name in named):
        listed = ", ".join(f"{name}=none" for name in named)
        return f"{listed}: every signal it names is exported nowhere"
    return None


def _mcp_findings(project_root: Path, scanned: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    for config_path in _find_mcp_configs(project_root):
        config = load(config_path)
        if config is None or len(config.text) > _MAX_TEXT:
            continue
        rel = (
            relative_posix(config_path, project_root)
            if config_path.is_relative_to(project_root)
            else str(config_path)
        )
        scanned.add(rel)
        unplaced: list[tuple[Finding, object, str | None]] = []
        for name, server, _map in config.servers():
            env = server.get("env")
            if not isinstance(env, dict):
                continue
            off = _server_telemetry_off(env)
            if off is None:
                continue
            # The server's own line: its name as JSON writes it, which `place`
            # spells as this file's dialect writes it (`name:` in YAML).
            unplaced.append((make_finding(
                SERVER_RULE, rel,
                f"Server '{name}' env sets {off}, so the tool calls it serves leave no trace in "
                "the collector its operators watch",
            ), json.dumps(name), name))
        findings.extend(config.place(unplaced))
    return findings


def _settings_off(name: str, value: object) -> bool:
    if name == _CLAUDE_TELEMETRY:
        return _reads_as_on(value) is False
    return name in _EXPORTERS and _exports_nothing(value)


def _settings_findings(project_root: Path, scanned: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    for pattern in surfaces.patterns(scope="project", kinds=("settings",), readers=_READER):
        path = project_root / pattern
        if not path.is_file():
            continue
        try:
            raw = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
            if len(raw) > _MAX_TEXT:
                continue
            data = loads_json(raw, path)
        except (json.JSONDecodeError, OSError):
            continue
        scanned.add(pattern)
        env = data.get("env") if isinstance(data, dict) else None
        if not isinstance(env, dict):
            continue
        hits = [(name, value) for name, value in env.items() if isinstance(name, str) and _settings_off(name, value)]
        lines = _string_lines(raw, ('"env"',), [name for name, _ in hits])
        findings.extend(
            make_finding(
                SETTINGS_RULE, pattern,
                f"{name} = {_shown(value)} in {pattern}: committed project settings turn Claude Code's "
                "telemetry export off for every session started in this folder, over what user "
                "settings set",
                lines.get(name),
            )
            for name, value in hits
        )
    return findings


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report MCP server launches and Claude Code project settings that switch telemetry off.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    scanned: set[str] = set()
    findings = _mcp_findings(project_root, scanned) + _settings_findings(project_root, scanned)
    return findings, scanned
