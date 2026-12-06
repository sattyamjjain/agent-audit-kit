"""`aak scan --machine`: this user's and the machine-wide agent configs, read offline.

The autouse `_isolated_home` fixture (conftest.py) points HOME at an empty
directory and the surface table's system rows at an empty stand-in for the file
system's root; each test builds the client configs it reads there at run time
(`tests/_host_probes.py`).
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit import surfaces
from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.output import json_report
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import all_rule_ids

from _host_probes import build_home, expected

REPO = Path(__file__).resolve().parent.parent

#: The clients the machine-wide inventory must cover (the report's top ten, then four more).
CLIENTS = (
    "claude-code", "claude-desktop", "cursor", "vscode-copilot", "openai-codex", "gemini-cli", "devin-desktop",
    "kiro", "cline", "zed", "opencode", "goose", "continue", "amp",
)


def _home() -> Path:
    return Path(os.environ["HOME"])


def _system_root() -> Path:
    root = surfaces._SYSTEM_ROOT
    assert root is not None
    return root


def _by_file(findings: list[Any]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for finding in findings:
        out.setdefault(finding.file_path, set()).add(finding.rule_id)
    return out


def test_a_machine_scan_reports_every_client_probe() -> None:
    written = build_home(_home(), _system_root())
    here = {s.client for s in surfaces.rows(os_name=surfaces.current_os()) if s.scope != "project" and s.readers}
    assert {surface.client for surface in written.values()} >= set(CLIENTS) & here
    assert len(set(CLIENTS) & here) >= 12
    result = run_scan(Path("."), scope="machine")
    assert result.scope == "machine"
    found = _by_file(result.findings)
    missing = {
        path.as_posix(): sorted(expected(surface) - found.get(path.as_posix(), set()))
        for path, surface in written.items()
        if expected(surface) - found.get(path.as_posix(), set())
    }
    assert missing == {}
    assert all(Path(f.file_path).is_absolute() for f in result.findings if not f.file_path.startswith("<"))


def test_a_machine_scan_reads_no_project_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The working directory's `.mcp.json` is a project's, and `--machine` reads none."""
    project = tmp_path / "project"
    project.mkdir()
    (project / ".mcp.json").write_text(json.dumps({"mcpServers": {"x": {"url": "http://10.0.0.9:1/" + "mcp"}}}))
    monkeypatch.chdir(project)
    result = run_scan(project, scope="machine")
    assert not [f for f in result.findings if ".mcp.json" in f.file_path]
    assert result.files_scanned == 0


def test_the_machine_scan_runs_only_the_scanners_that_take_the_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit import engine

    ran: list[str] = []
    registry = engine._get_registry()
    for reg in registry:
        original = reg.scan_fn

        def spy(*args: Any, _name: str = reg.name, _fn: Any = original, **kwargs: Any) -> Any:
            ran.append(_name)
            return _fn(*args, **kwargs)

        monkeypatch.setattr(reg, "scan_fn", spy)
    run_scan(Path("."), scope="machine")
    expected = [reg.name for reg in registry if "surface_scope" in reg.kwargs_keys]
    assert ran == expected
    assert "Secret exposure" not in ran  # a user's own credentials sit in their own configs


def test_rules_evaluated_counts_the_rules_the_machine_scanners_name() -> None:
    result = run_scan(Path("."), scope="machine")
    assert 30 < result.rules_evaluated < len(all_rule_ids())


def test_run_scan_refuses_an_unknown_scope() -> None:
    with pytest.raises(ValueError, match="scope must be one of"):
        run_scan(Path("."), scope="home")


def test_a_project_scan_is_unchanged_by_the_scope_parameter() -> None:
    """The golden: a project scan with the default scope and with `scope="project"` is the same report."""
    root = REPO / "examples" / "vulnerable-configs"

    def report(**kwargs: Any) -> dict[str, Any]:
        result = run_scan(root, **kwargs)
        payload = json.loads(json_report.format_results(result, Severity.INFO, project_root=root))
        payload["summary"].pop("scanDurationMs")
        return payload

    default, explicit = report(), report(scope="project")
    assert default == explicit
    assert "scope" not in default
    assert default["summary"]["total"] > 0


def test_include_user_config_reads_every_clients_user_configs(tmp_path: Path) -> None:
    """The flag reads each client's user MCP config the table lists, not only `~/.claude.json`."""
    written = build_home(_home())
    project = tmp_path / "project"
    project.mkdir()
    found = _by_file(run_scan(project, include_user_config=True).findings)
    cursor = _home() / ".cursor" / "mcp.json"
    assert cursor in written
    assert {"AAK-MCP-001", "AAK-TRANSPORT-001", "AAK-SUPPLY-001"} <= found[cursor.as_posix()]
    # A system file is read by `--machine` alone.
    system = build_home(_home(), _system_root())
    machine_only = [p.as_posix() for p, s in system.items() if s.scope == "system"]
    assert machine_only
    assert not set(machine_only) & set(found)


def test_a_user_key_is_one_level_lower_than_a_project_one(tmp_path: Path) -> None:
    """Codex's `approval_policy = "never"` in the user's own config.toml is reported one level
    lower than in a project's, in a machine scan as under --include-user-config."""
    build_home(_home())
    project = tmp_path / "project"
    (project / ".codex").mkdir(parents=True)
    (project / ".codex" / "config.toml").write_text('approval_policy = "never"\n', encoding="utf-8")
    project_scan = run_scan(project)
    machine = run_scan(Path("."), scope="machine")

    def severity(findings: list[Any], suffix: str) -> Severity:
        return next(f.severity for f in findings if f.rule_id == "AAK-CODEX-001" and f.file_path.endswith(suffix))

    user_file = (_home() / ".codex" / "config.toml").as_posix()
    assert severity(machine.findings, user_file).numeric() == severity(project_scan.findings, ".codex/config.toml").numeric() - 1


# ---- The command ----------------------------------------------------------------


def _scan(*args: str) -> Any:
    return CliRunner().invoke(cli, ["scan", *args])


def test_machine_with_a_path_is_a_usage_error(tmp_path: Path) -> None:
    result = _scan(str(tmp_path), "--machine")
    assert result.exit_code == 2
    assert "--machine reads this machine's agent configs, not a project" in result.output


@pytest.mark.parametrize("extra", [
    ["--diff", "HEAD"], ["--sessions", "."], ["--llm-scan"], ["--probe-tls"],
])
def test_machine_with_a_project_option_is_a_usage_error(extra: list[str]) -> None:
    result = _scan("--machine", *extra)
    assert result.exit_code == 2
    assert "--machine cannot be combined with" in result.output


@pytest.mark.parametrize("extra", [["--stdin", "--as", ".mcp.json"], ["--stdin"], ["--as", ".mcp.json"]])
def test_machine_and_stdin_are_exclusive(extra: list[str]) -> None:
    result = CliRunner().invoke(cli, ["scan", "--machine", *extra], input="{}")
    assert result.exit_code == 2
    assert "--machine and --stdin cannot be combined" in result.output


def test_machine_json_names_its_scope_and_absolute_paths() -> None:
    build_home(_home())
    result = _scan("--machine", "--format", "json", "--fail-on", "none")
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["scope"] == "machine"
    assert payload["summary"]["agentSurfaceFiles"] > 10
    assert payload["findings"]
    assert all(Path(f["filePath"]).is_absolute() for f in payload["findings"])


def test_machine_sarif_locations_are_file_uris() -> None:
    build_home(_home())
    result = _scan("--machine", "--format", "sarif", "--fail-on", "none")
    assert result.exit_code == 0, result.output
    locations = [r["locations"][0]["physicalLocation"]["artifactLocation"] for r in json.loads(result.output)["runs"][0]["results"]]
    assert locations
    assert all(loc["uri"].startswith("file:") and "uriBaseId" not in loc for loc in locations)


def test_machine_console_footer_names_the_scope() -> None:
    build_home(_home())
    result = _scan("--machine", "--fail-on", "none")
    assert result.exit_code == 0, result.output
    assert "Scope: this user's and this machine's agent configs" in result.output


def test_an_empty_machine_says_it_judged_nothing() -> None:
    result = _scan("--machine", "--fail-on", "none")
    assert result.exit_code == 0, result.output
    assert "NOTICE: no agent configuration was found for this user or machine-wide" in result.output


def test_machine_fails_on_critical_like_a_project_scan() -> None:
    """The Intune detection script's contract: `aak scan --machine --fail-on critical` exits 1 on a hit."""
    build_home(_home())
    assert _scan("--machine", "--fail-on", "critical").exit_code == 1


def test_machine_ignores_a_config_in_the_home_unless_named() -> None:
    build_home(_home())
    (_home() / ".agent-audit-kit.yml").write_text("fail-on: none\nllm-scan: true\n", encoding="utf-8")
    assert _scan("--machine", "--fail-on", "critical").exit_code == 1
    named = _scan("--machine", "--config", str(_home() / ".agent-audit-kit.yml"))
    assert named.exit_code == 2
    assert "--machine cannot be combined with --llm-scan" in named.output


def test_a_machine_scan_opens_no_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every remote URL a user's config names stays text: no connect, no name lookup."""
    build_home(_home(), _system_root())
    calls: list[str] = []

    def trap(name: str) -> Any:
        def refuse(*args: object, **kwargs: object) -> Any:
            calls.append(name)
            raise OSError(f"network use trapped: {name}")
        return refuse

    monkeypatch.setattr(socket.socket, "connect", trap("socket.connect"))
    monkeypatch.setattr(socket, "create_connection", trap("create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", trap("getaddrinfo"))
    result = _scan("--machine", "--format", "json", "--fail-on", "none")
    assert calls == []
    assert result.exit_code == 0, result.output
