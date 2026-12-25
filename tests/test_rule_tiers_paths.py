"""The advisory tier on every path that reports findings, so no two surfaces disagree.

`tests/test_rule_tiers.py` holds the tier and `aak scan`. Here: `aak score` and its
badge, `aak notify`, `aak report`, the one-file checks (`aak check-file`, `aak scan
--stdin`, the language server, the MCP server's `aak_check_config`), the config
gate's decisions and notes, and its session summary. Each hides the findings of
advisory-tier rules as `aak scan` does, under the same `include-advisory` setting.
"""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any

import pytest

from _cli import split_runner

from agent_audit_kit.cli import cli
from agent_audit_kit.commands.hook import run_hook
from agent_audit_kit.gate import session, settings
from agent_audit_kit.ide import lsp_diag
from agent_audit_kit.mcp_server import tools
from agent_audit_kit.rules import tiers

ATTEST = "AAK-MCP-ATTEST-001"
HIDDEN = "1 advisory finding hidden"
#: One server AAK reports only through the advisory rule.
ONE = {"mcpServers": {"local": {"command": "node", "args": ["server.js"]}}}
#: That server and a plain-http remote, a CRITICAL beside the advisory findings: AAK-TRANSPORT-001
#: for the cleartext URL (the missing credential, AAK-MCP-001, is INFO from a config alone).
CRITICAL_RULE = "AAK-TRANSPORT-001"
MIXED = {"mcpServers": {
    "local": {"command": "node", "args": ["server.js"]},
    "remote": {"type": "http", "url": "http://mcp.example.com/mcp"},
}}
INCLUDE = "include-advisory: true\n"


def _project(root: Path, servers: dict[str, Any] = ONE, config: str | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / ".mcp.json").write_text(json.dumps(servers, indent=2) + "\n", encoding="utf-8")
    if config is not None:
        (root / ".agent-audit-kit.yml").write_text(config, encoding="utf-8")
    return root


def _cli(*args: str, stdin: str | None = None) -> tuple[int, str, str]:
    result = split_runner().invoke(cli, list(args), input=stdin)
    if result.exception and not isinstance(result.exception, SystemExit):
        raise result.exception
    return result.exit_code, result.stdout, result.stderr


# ---- aak score and its badge ------------------------------------------------------------


@pytest.mark.parametrize(("config", "flag", "hidden"), [
    (None, [], True), (INCLUDE, [], False), (None, ["--include-advisory"], False),
])
def test_aak_score_and_aak_scan_score_agree(tmp_path: Path, config: str | None, flag: list[str], hidden: bool) -> None:
    root = _project(tmp_path / "p", config=config)
    _, out, _ = _cli("score", str(root), *flag)
    match = re.search(r"Security Score: (\d+)/100", out)
    assert match, out
    _, scanned, _ = _cli("scan", str(root), "--format", "json", "--score", "--fail-on", "none", *flag)
    assert int(match.group(1)) == json.loads(scanned)["score"]
    assert (int(match.group(1)) == 100) is hidden
    assert (HIDDEN in out) is hidden


def test_the_badge_provenance_counts_what_the_grade_left_out(tmp_path: Path) -> None:
    root = _project(tmp_path / "p")
    badge = tmp_path / "out" / "badge.json"
    badge.parent.mkdir()
    code, _, err = _cli("score", str(root), "--badge-json", "-o", str(badge))
    assert code == 0, err
    prov = json.loads((badge.parent / "badge-provenance.json").read_text(encoding="utf-8"))
    assert prov["advisoryHidden"] == 1 and prov["score"] == 100 and prov["findings"]["medium"] == 0


# ---- aak notify and aak report ---------------------------------------------------------


@pytest.mark.parametrize(("flag", "posted"), [([], 0), (["--include-advisory"], 1)])
def test_notify_sends_what_aak_scan_lists(tmp_path: Path, flag: list[str], posted: int) -> None:
    root = _project(tmp_path / "p")
    sinks = tmp_path / "notify.yaml"
    sinks.write_text(
        "sinks:\n  - kind: pagerduty\n    routing_key_env: AAK_TEST_PD_KEY\n    min_severity: medium\n",
        encoding="utf-8",
    )
    code, out, err = _cli("notify", str(root), "--config", str(sinks), "--dry-run", *flag)
    assert code == 0, err
    assert f"would post {posted} finding(s) at or above MEDIUM" in out
    assert (HIDDEN in err) is (posted == 0)


@pytest.mark.parametrize(("flag", "listed"), [([], False), (["--include-advisory"], True)])
def test_report_maps_what_aak_scan_lists(tmp_path: Path, flag: list[str], listed: bool) -> None:
    root = _project(tmp_path / "p")
    out = tmp_path / "soc2.txt"
    code, _, err = _cli("report", str(root), "--framework", "soc2", "--format", "text", "-o", str(out), *flag)
    assert code == 0, err
    assert (ATTEST in out.read_text(encoding="utf-8")) is listed
    assert (HIDDEN in err) is not listed


# ---- The one-file checks ----------------------------------------------------------------


@pytest.mark.parametrize(("config", "flag", "listed"), [
    (None, [], False), (INCLUDE, [], True), (None, ["--include-advisory"], True), (f"rules: [{ATTEST}]\n", [], True),
])
def test_check_file_and_scan_stdin_hide_it_and_say_so(
    tmp_path: Path, config: str | None, flag: list[str], listed: bool,
) -> None:
    root = _project(tmp_path / "p", config=config)
    target = str(root / ".mcp.json")
    _, console, _ = _cli("check-file", target, *flag)
    assert (ATTEST in console) is listed and (HIDDEN in console) is not listed
    _, out, _ = _cli("check-file", target, "--format", "json", *flag)
    doc = json.loads(out)
    assert ([f["ruleId"] for f in doc["findings"]] == [ATTEST]) is listed
    assert doc["summary"].get("advisoryHidden", 0) == (0 if listed else 1)
    _, out, _ = _cli("check-file", target, "--format", "compact", *flag)
    assert any(HIDDEN in note for note in json.loads(out)["notes"]) is not listed
    content = (root / ".mcp.json").read_text(encoding="utf-8")
    _, stdin, _ = _cli("scan", str(root), "--stdin", "--as", ".mcp.json", "--format", "json", *flag, stdin=content)
    timeless = {k: v for k, v in doc["summary"].items() if k != "scanDurationMs"}
    assert {k: v for k, v in json.loads(stdin)["summary"].items() if k != "scanDurationMs"} == timeless


@pytest.mark.parametrize(("config", "hidden"), [(None, 1), (INCLUDE, 0)])
def test_the_mcp_check_tool_hides_it_and_says_so(tmp_path: Path, config: str | None, hidden: int) -> None:
    root = _project(tmp_path / "p", config=config)
    doc = tools.check_config(tools.ToolContext(root=root.resolve()), {"path": ".mcp.json"})
    assert doc["counts"]["medium"] == 1 - hidden
    assert any(HIDDEN in note for note in doc["notes"]) is bool(hidden)


def _keys(findings: list[Any]) -> list[tuple[str, int | None]]:
    return sorted((f.rule_id, f.line_number) for f in findings)


@pytest.mark.parametrize("config", [None, INCLUDE])
def test_the_language_server_and_the_scan_hide_the_same_findings(tmp_path: Path, config: str | None) -> None:
    """The extension shows a scan finding only when the server has not reported the
    same rule on the same line; that holds when both leave out the same findings."""
    root = _project(tmp_path / "p", MIXED, config)
    _, out, _ = _cli("scan", str(root), "--format", "json", "--fail-on", "none")
    scanned = sorted((f["ruleId"], f["lineNumber"]) for f in json.loads(out)["findings"] if f["filePath"] == ".mcp.json")
    served = _keys(lsp_diag.check_buffer(root / ".mcp.json"))
    folder = sorted((d["code"], d["range"]["start"]["line"] + 1) for d in lsp_diag.diagnostics_for(root))
    for keys in (scanned, served, folder):
        assert any(rule == ATTEST for rule, _ in keys) is (config is not None)
        assert any(rule == CRITICAL_RULE for rule, _ in keys)
    assert [k for k in scanned if k[0] in tiers.ADVISORY] == [k for k in served if k[0] in tiers.ADVISORY]


# ---- The config gate ---------------------------------------------------------------------


def _edit(root: Path, servers: dict[str, Any]) -> bytes:
    doc = {"cwd": str(root), "tool_name": "Write", "tool_input": {
        "file_path": str(root / ".mcp.json"), "content": json.dumps(servers, indent=2) + "\n"}}
    return json.dumps(doc).encode()


def _denial(root: Path, servers: dict[str, Any], level: str) -> str:
    """Claude Code's deny reason for an edit writing `servers`, or "" when it does not deny."""
    stdout, _, _ = run_hook(
        "claude", "pre-tool-use", io.BytesIO(_edit(root, servers)), settings.from_options(level, env={}),
    )
    inner = json.loads(stdout).get("hookSpecificOutput", {}) if stdout.strip() else {}
    return inner.get("permissionDecisionReason", "") if inner.get("permissionDecision") == "deny" else ""


@pytest.mark.parametrize("level", settings.FAIL_ON_LEVELS)
@pytest.mark.parametrize(("start", "servers"), [({"mcpServers": {}}, ONE), (ONE, MIXED)], ids=["advisory-only", "critical"])
def test_the_gate_decides_as_before_at_every_threshold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, level: str, start: dict[str, Any], servers: dict[str, Any],
) -> None:
    """The decision reads every finding: an edit that adds only an advisory finding is
    denied at a MEDIUM or lower `fail-on` exactly as before the tier, and let through above."""
    root = _project(tmp_path / "p", start, config="")
    decided = _denial(root, servers, level)
    monkeypatch.setattr(tiers, "ADVISORY", frozenset())
    assert decided == _denial(root, servers, level)
    if servers is ONE:
        assert bool(decided) is (level in ("medium", "low", "info")) and (ATTEST in decided) is bool(decided)
    else:
        assert CRITICAL_RULE in decided


def test_the_gate_note_leaves_the_hidden_findings_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _project(tmp_path / "p", {"mcpServers": {}}, config="")
    doc = {"cwd": str(root), "tool_name": "Write", "tool_input": {
        "file_path": str(root / ".mcp.json"), "content": json.dumps(ONE, indent=2) + "\n"}}

    def note() -> str:
        stdout, _, _ = run_hook("claude", "pre-tool-use", io.BytesIO(json.dumps(doc).encode()),
                                settings.from_options(env={}))
        return json.loads(stdout).get("hookSpecificOutput", {}).get("additionalContext", "") if stdout.strip() else ""

    assert ATTEST not in note()
    (root / ".agent-audit-kit.yml").write_text(INCLUDE, encoding="utf-8")
    assert ATTEST in note()


@pytest.mark.parametrize(("config", "hidden"), [(None, True), (INCLUDE, False)])
def test_the_session_summary_hides_what_aak_scan_hides(tmp_path: Path, config: str | None, hidden: bool) -> None:
    root = _project(tmp_path / "p", config=config)
    text = session.summary(root, settings.from_options(env={}), version="1")
    assert (ATTEST in text) is not hidden
    assert (HIDDEN in text) is hidden
