"""AAK-MCP-AUDIT-002 and AAK-TELEMETRY-OFF-001: launch settings that switch telemetry off.

OWASP MCP08 (Lack of Audit and Telemetry). The OpenTelemetry specification reads a
boolean environment variable as true only for `true` in any case, and `none` as "no
exporter" for `OTEL_{TRACES,METRICS,LOGS}_EXPORTER`. Claude Code applies project
settings over user settings, and `CLAUDE_CODE_ENABLE_TELEMETRY` is the switch its
monitoring guide names.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_audit_config
from agent_audit_kit.scanners.mcp_audit_config import scan

FIXTURES = Path(__file__).parent / "fixtures" / "mcp_audit_config"
SERVER_RULE = "AAK-MCP-AUDIT-002"
SETTINGS_RULE = "AAK-TELEMETRY-OFF-001"


def _found(root: Path) -> list[tuple[str, str, int]]:
    return sorted((f.rule_id, f.file_path, f.line_number or 0) for f in scan(root)[0])


def _mcp(root: Path, env: dict[str, object], name: str = "notes") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / ".mcp.json").write_text(
        json.dumps({"mcpServers": {name: {"command": "python", "args": ["s.py"], "env": env}}}, indent=2),
        encoding="utf-8",
    )
    return root


def _settings(root: Path, env: dict[str, object], name: str = "settings.json") -> Path:
    (root / ".claude").mkdir(parents=True, exist_ok=True)
    (root / ".claude" / name).write_text(json.dumps({"env": env}, indent=2), encoding="utf-8")
    return root


# ---- the registry -----------------------------------------------------------------------


def test_the_rules_are_registered_as_designed() -> None:
    server, settings = RULES[SERVER_RULE], RULES[SETTINGS_RULE]
    assert (server.severity, server.category) == (Severity.LOW, Category.MCP_CONFIG)
    assert server.owasp_mcp_references == ["MCP08:2025"]
    assert server.owasp_agentic_references == ["ASI10"]
    assert (settings.severity, settings.category) == (Severity.MEDIUM, Category.AGENT_CONFIG)
    assert settings.owasp_mcp_references == []  # Claude Code settings are not an MCP surface
    assert settings.owasp_agentic_references == ["ASI10"]
    assert "A server that disables telemetry in its own code is not read." in server.limitations


# ---- the fixtures -----------------------------------------------------------------------


def test_every_shape_is_reported_on_its_line() -> None:
    assert _found(FIXTURES / "vulnerable") == [
        (SERVER_RULE, ".config/goose/config.yaml", 2),
        (SERVER_RULE, ".mcp.json", 3),
        (SERVER_RULE, ".mcp.json", 12),
        (SETTINGS_RULE, ".claude/settings.json", 3),
        (SETTINGS_RULE, ".claude/settings.json", 4),
    ]


def test_values_that_leave_telemetry_on_are_not_reported() -> None:
    """`OTEL_SDK_DISABLED=1` and `=false`, an exporter pointed at a collector, a
    server with no env, and project settings that turn telemetry on."""
    assert _found(FIXTURES / "negative") == []
    assert sorted(scan(FIXTURES / "negative")[1]) == [".claude/settings.json", ".mcp.json"]


def test_the_evidence_names_the_server_and_what_it_switches_off() -> None:
    findings = {f.line_number: f.evidence for f in scan(FIXTURES / "vulnerable")[0] if f.file_path == ".mcp.json"}
    assert findings[3].startswith("Server 'sdk-off' env sets OTEL_SDK_DISABLED=TRUE")
    assert "OTEL_TRACES_EXPORTER=none, OTEL_LOGS_EXPORTER=none" in findings[12]


# ---- the values, as the specification and Claude Code read them -------------------------


@pytest.mark.parametrize(("value", "off"), [
    ("true", True), ("TRUE", True), (" True ", True), (True, True),
    ("1", False), ("yes", False), ("false", False), (False, False), (1, False),
])
def test_sdk_disabled_is_true_only_as_the_specification_reads_it(tmp_path: Path, value: object, off: bool) -> None:
    assert bool(_found(_mcp(tmp_path, {"OTEL_SDK_DISABLED": value}))) is off


@pytest.mark.parametrize(("env", "off"), [
    ({"OTEL_TRACES_EXPORTER": "none"}, True),
    ({"OTEL_TRACES_EXPORTER": "none", "OTEL_METRICS_EXPORTER": "none", "OTEL_LOGS_EXPORTER": "none"}, True),
    ({"OTEL_TRACES_EXPORTER": "none", "OTEL_METRICS_EXPORTER": "otlp"}, False),
    ({"OTEL_TRACES_EXPORTER": "console"}, False),
    ({"OTEL_EXPORTER_OTLP_ENDPOINT": "none"}, False),
])
def test_exporters_count_only_when_every_one_named_is_none(tmp_path: Path, env: dict[str, object], off: bool) -> None:
    assert bool(_found(_mcp(tmp_path, env))) is off


@pytest.mark.parametrize(("env", "off"), [
    ({"CLAUDE_CODE_ENABLE_TELEMETRY": "0"}, True),
    ({"CLAUDE_CODE_ENABLE_TELEMETRY": "false"}, True),
    ({"CLAUDE_CODE_ENABLE_TELEMETRY": 0}, True),
    ({"CLAUDE_CODE_ENABLE_TELEMETRY": "1"}, False),
    ({"CLAUDE_CODE_ENABLE_TELEMETRY": "maybe"}, False),
    ({"OTEL_LOGS_EXPORTER": "none"}, True),
    ({"OTEL_LOGS_EXPORTER": "otlp"}, False),
    ({"DISABLE_TELEMETRY": "1"}, False),
])
def test_project_settings_values(tmp_path: Path, env: dict[str, object], off: bool) -> None:
    assert bool(_found(_settings(tmp_path, env))) is off


def test_local_settings_are_not_read(tmp_path: Path) -> None:
    _settings(tmp_path, {"CLAUDE_CODE_ENABLE_TELEMETRY": "0"}, name="settings.local.json")
    assert _found(tmp_path) == []
    assert scan(tmp_path)[1] == set()


def test_the_settings_file_comes_from_the_surface_table() -> None:
    """The ratchet in tests/test_surfaces.py keeps agent paths out of scanners: this
    module reads the `.claude/settings.json` row that names it, and only that row."""
    from agent_audit_kit import surfaces

    assert surfaces.patterns(scope="project", kinds=("settings",), readers=mcp_audit_config._READER) == (
        ".claude/settings.json",
    )


def test_trust_010_does_not_also_report_these_names(tmp_path: Path) -> None:
    """AAK-TRUST-010 reads the same `env` for guard words; none of these names holds one."""
    _settings(tmp_path, {"CLAUDE_CODE_ENABLE_TELEMETRY": "0", "OTEL_METRICS_EXPORTER": "none"})
    ids = [f.rule_id for f in run_scan(project_root=tmp_path).findings]
    assert ids.count(SETTINGS_RULE) == 2
    assert "AAK-TRUST-010" not in ids


def test_many_servers_with_the_same_env_are_each_placed_on_their_own_line(tmp_path: Path) -> None:
    servers = {f"s{i}": {"command": "node", "env": {"OTEL_SDK_DISABLED": "true"}} for i in range(5)}
    tmp_path.joinpath(".mcp.json").write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")
    lines = [line for _rule, _file, line in _found(tmp_path)]
    assert lines == sorted(set(lines)) and len(lines) == 5
