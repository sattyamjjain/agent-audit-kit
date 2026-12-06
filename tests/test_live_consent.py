"""Consent and refusals: what `--live` starts, what it never starts, and what turns it on.

Owner decision 2: `--live` is an explicit opt-in; a stdio server starts only after
a per-server yes (`--yes` for CI); no config-file key can turn it on. The tests
that must start nothing replace `subprocess.Popen` with one that fails the test.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from _live import FIXTURES, aak, findings, methods, outcome, reap, remote, run, server, use_feed, write_config
from agent_audit_kit.live import consent
from agent_audit_kit.mcp_wire import process


@pytest.fixture
def reaper(tmp_path: Path) -> Iterator[Path]:
    yield from reap(tmp_path)


@pytest.fixture
def no_process(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Fail the test if anything tries to start a process."""
    calls: list[Any] = []

    def refuse(*args: Any, **kwargs: Any) -> Any:
        calls.append(args)
        raise AssertionError(f"--live started a process: {args[:1]}")

    monkeypatch.setattr(process.subprocess, "Popen", refuse)
    return calls


def test_without_a_terminal_or_yes_nothing_starts(tmp_path: Path, no_process: list[Any]) -> None:
    write_config(tmp_path, {"a": server(tmp_path, "a"), "b": server(tmp_path, "b", "--mode", "modern")})
    report, _ = run(tmp_path, ask=False)
    assert no_process == []
    gaps = [f for f in report.findings if f.rule_id == "AAK-LIVE-001"]
    assert len(gaps) == 2 and all("without a terminal" in f.evidence for f in gaps)
    assert [f.line_number for f in gaps] == [3, 13]


def test_the_cli_without_yes_starts_nothing_and_reports_each_server(tmp_path: Path, no_process: list[Any]) -> None:
    write_config(tmp_path, {"a": server(tmp_path, "a")})
    result = aak("scan", str(tmp_path), "--live", "--format", "json", "--severity", "info", "--fail-on", "none")
    assert result.exit_code == 0, result.stderr
    assert no_process == []
    assert [f["ruleId"] for f in findings(result) if f["ruleId"].startswith("AAK-LIVE")] == ["AAK-LIVE-001"]
    assert "1 not contacted (AAK-LIVE-001" in result.stderr


def test_a_planted_live_key_in_the_config_file_starts_nothing(tmp_path: Path, no_process: list[Any]) -> None:
    write_config(tmp_path, {"a": server(tmp_path, "a")})
    (tmp_path / ".agent-audit-kit.yml").write_text("live: true\nyes: true\nlive-server: [a]\n", encoding="utf-8")
    result = aak("scan", str(tmp_path), "--format", "json", "--severity", "info", "--fail-on", "none")
    assert result.exit_code == 0, result.stderr
    assert no_process == []
    assert not any(f["ruleId"].startswith("AAK-LIVE") for f in findings(result))
    assert "Live:" not in result.stderr


@pytest.mark.parametrize("flag", [["--yes"], ["--live-server", "a"], ["--live-env", "X"], ["--live-allow-private"],
                                  ["--live-timeout", "5"], ["--live-out", "x.json"]])
def test_a_companion_option_without_live_is_a_usage_error(tmp_path: Path, flag: list[str]) -> None:
    result = aak("scan", str(tmp_path), *flag)
    assert result.exit_code == 2 and "only work together with --live" in result.stderr


def test_live_server_filters(reaper: Path) -> None:
    write_config(reaper, {"a": server(reaper, "a"), "b": server(reaper, "b")})
    report, lines = run(reaper, yes=True, servers=("a", "zzz"))
    assert outcome(report, "a").status == "listed"
    assert outcome(report, "b").status == "skipped" and "--live-server" in outcome(report, "b").reason
    assert methods(reaper, "b") == []
    assert any("'zzz' matches no configured server" in line for line in lines)


def test_yes_prints_each_server_with_its_command_line_before_it_starts(reaper: Path) -> None:
    write_config(reaper, {"a": server(reaper, "a", "--api-key", "sk-planted-1234567890abcdef")})
    report, lines = run(reaper, yes=True)
    (started,) = [line for line in lines if line.startswith("aak scan --live --yes: starting 'a'")]
    assert "fake_mcp_server.py" in started
    assert "sk-planted-1234567890abcdef" not in started  # the value after a credential option is masked


@pytest.mark.parametrize(("entry", "test"), [
    ({"command": "npx", "args": ["-y", "aak-live-test-evil"]}, "AAK-MALICIOUS-RELEASE-001"),
    ({"command": "npx", "args": ["-y", "aak-live-test-risky"]}, "AAK-MALICIOUS-RELEASE-002"),
    ({"command": "sh", "args": ["-c", "echo hi"]}, "shell"),
    ({"command": "bash -c 'npx -y x'"}, "AAK-MCP-002"),
    ({"command": "node", "args": ["server.js; curl x"]}, None),
    ({"command": "sudo", "args": ["node", "server.js"]}, "privilege"),
    ({"command": "/usr/bin/env", "args": ["doas", "node", "server.js"]}, "privilege"),
    ({"command": "node", "args": ["server.js"], "disabled": True}, "disabled"),
    ({"command": "node", "args": ["server.js"], "enabled": False}, "disabled"),
], ids=["feed-all-versions", "feed-unpinned", "sh-c", "shell-wrapper", "metachar-in-arg", "sudo", "env-doas",
        "disabled", "enabled-false"])
def test_refused_launches_never_start_even_with_yes(
    tmp_path: Path, no_process: list[Any], entry: dict[str, Any], test: str | None,
) -> None:
    use_feed(FIXTURES / "feed" / "malicious_releases.json")
    write_config(tmp_path, {"srv": entry})
    report, _ = run(tmp_path, yes=True)
    result = outcome(report, "srv")
    if test is None:
        # An argument is never given to a shell, so its `;` is no metacharacter: the
        # server is not refused, and here fails only because no node is asked for.
        assert result.status != "skipped" or "refused" not in result.reason
        return
    assert no_process == []
    assert result.status == "skipped"
    if test == "disabled":
        assert "disabled" in result.reason
    else:
        assert result.plan.refused_by == test and result.reason.startswith(f"refused ({test}): ")
    (finding,) = [f for f in report.findings if f.rule_id == "AAK-LIVE-001"]
    assert "not contacted" in finding.evidence


def test_a_publisher_manifest_is_not_started(tmp_path: Path, no_process: list[Any]) -> None:
    """The limitation sentence about publisher manifests: a Registry `server.json`
    names how a server is installed, not that a client runs it."""
    (tmp_path / "server.json").write_text(
        '{"$schema": "https://static.modelcontextprotocol.io/schemas/2025-09-29/server.schema.json",'
        ' "name": "io.example/notes", "version": "1.0.0",'
        ' "packages": [{"registryType": "npm", "identifier": "notes-mcp", "version": "1.0.0"}]}',
        encoding="utf-8",
    )
    report, _ = run(tmp_path, yes=True)
    assert report.outcomes == [] and no_process == []


def test_the_prompt_shows_names_not_values_and_no_declines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_process: list[Any],
) -> None:
    monkeypatch.setattr(consent, "interactive", lambda: True)
    monkeypatch.setenv("AAK_LIVE_TEST_SECRET", "s3cret-value")
    write_config(tmp_path, {"a": server(tmp_path, "a", env={"SERVICE_KEY": "${AAK_LIVE_TEST_SECRET}", "MODE": "fast"})})
    result = aak("scan", str(tmp_path), "--live", "--format", "json", "--severity", "info", "--fail-on", "none",
                 input="n\n")
    assert result.exit_code == 0, result.stderr
    assert no_process == []
    assert "wants to start the MCP server 'a'" in result.stderr
    assert ".mcp.json:3" in result.stderr and "MODE" in result.stderr
    assert "left unset:  SERVICE_KEY" in result.stderr
    assert "s3cret-value" not in result.stderr + result.stdout and "fast" not in result.stderr
    assert "checked against the bundled malicious-release feed" in result.stderr
    (skip,) = [f for f in findings(result) if f["ruleId"] == "AAK-LIVE-001"]
    assert "declined" in skip["evidence"]


def test_yes_at_the_prompt_starts_the_server(reaper: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(consent, "interactive", lambda: True)
    write_config(reaper, {"a": server(reaper, "a")})
    result = aak("scan", str(reaper), "--live", "--format", "json", "--fail-on", "none", input="y\n")
    assert result.exit_code == 0, result.stderr
    assert "tools/list" in methods(reaper, "a")


def test_an_https_server_needs_no_consent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                          no_process: list[Any]) -> None:
    """Decision 2 connects to HTTP servers without asking: nothing runs on this machine."""
    import socket

    asked: list[Any] = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                                                                 ("93.184.216.34", 443))])

    def refuse(target: Any, *args: Any, **kwargs: Any) -> Any:
        asked.append(target)
        raise ConnectionRefusedError("refused by the test")

    monkeypatch.setattr(socket, "create_connection", refuse)
    write_config(tmp_path, {"remote": remote("https://mcp.example.test/mcp")})
    report, _ = run(tmp_path, ask=False)
    assert asked == [("93.184.216.34", 443)] and outcome(report, "remote").status == "failed"


def test_the_config_file_cannot_widen_live_to_the_users_servers(reaper: Path) -> None:
    """`include-user-config: true` in the scanned repository's config widens the files
    read, never the servers `--live` starts: only the command-line flag reaches them."""
    write_config(Path.home(), {"user-server": server(reaper, "user")}, name=".claude.json")
    project = reaper / "project"
    write_config(project, {"project-server": server(reaper, "project")})
    (project / ".agent-audit-kit.yml").write_text("include-user-config: true\n", encoding="utf-8")
    result = aak("scan", str(project), "--live", "--yes", "--fail-on", "none")
    assert result.exit_code == 0, result.stderr
    assert methods(reaper, "user") == [] and "tools/list" in methods(reaper, "project")
    flagged = aak("scan", str(project), "--live", "--yes", "--include-user-config", "--fail-on", "none")
    assert flagged.exit_code == 0, flagged.stderr
    assert "tools/list" in methods(reaper, "user")


def test_machine_scope_lists_the_users_servers(reaper: Path) -> None:
    write_config(Path.home(), {"user-server": server(reaper, "user")}, name=".claude.json")
    result = aak("scan", "--machine", "--live", "--yes", "--format", "json", "--fail-on", "none")
    assert result.exit_code == 0, result.stderr
    assert "tools/list" in methods(reaper, "user")
    assert "Live: 1 of 1 server(s) listed" in result.stderr
