"""The advisory tier (`agent_audit_kit/rules/tiers.py`): `aak scan` hides the findings of
rules that fire on nearly every config, says how many, and `--include-advisory` shows
them unchanged.

The CLI tests run `aak scan` over one engine result (`commands.scan.run_scan` patched
to hand out copies of it), so two runs differ only in what the command did with it
and their output can be compared byte for byte. "Today's output" is the same command
with the tier emptied, which is what `aak scan` printed before the tier existed.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from _cli import split_runner

from agent_audit_kit.cli import cli
from agent_audit_kit.commands import scan as scan_module
from agent_audit_kit.engine import run_scan
from agent_audit_kit.mcp_server import tools
from agent_audit_kit.models import ScanResult, Severity
from agent_audit_kit.rules import tiers
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners._helpers import make_finding

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "research" / "state-of-mcp-2026" / "results.json"
ATTEST = "AAK-MCP-ATTEST-001"

#: One server AAK reports only through the advisory rule.
ATTEST_ONLY = {"mcpServers": {"local": {"command": "node", "args": ["server.js"]}}}
#: That server, one fetched through npx and one plain-http remote (a CRITICAL).
MIXED = {"mcpServers": {
    "local": {"command": "node", "args": ["server.js"]},
    "fetch": {"command": "npx", "args": ["-y", "@example-org/aak-tier-fixture"]},
    "remote": {"type": "http", "url": "http://mcp.example.com/mcp"},
}}


def _project(root: Path, config: dict[str, Any]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / ".mcp.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return root


def _invoke(*args: str) -> tuple[int, str, str]:
    result = split_runner().invoke(cli, ["scan", *args])
    if result.exception and not isinstance(result.exception, SystemExit):
        raise result.exception
    return result.exit_code, result.stdout, result.stderr


@pytest.fixture
def frozen(monkeypatch: pytest.MonkeyPatch) -> Callable[[Path], ScanResult]:
    """Scan a project once, then make every `aak scan` of it hand out a copy of that result."""

    def freeze(root: Path) -> ScanResult:
        base = run_scan(root)
        base.scan_duration_ms = 5.0
        monkeypatch.setattr(scan_module, "run_scan", lambda **_: copy.deepcopy(base))
        return base

    return freeze


# ---- The tier itself -------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", sorted(tiers.ADVISORY))
def test_every_advisory_rule_is_registered_and_at_most_medium(rule_id: str) -> None:
    assert rule_id in RULES
    assert RULES[rule_id].severity <= Severity.MEDIUM


@pytest.mark.parametrize("rule_id", sorted(tiers.ADVISORY))
def test_every_advisory_rule_fires_on_the_published_share_of_configs(rule_id: str) -> None:
    rate = json.loads(RESULTS.read_text(encoding="utf-8"))["rule_hit_rate"]
    assert rate[rule_id]["pct"] >= tiers.ADVISORY_MIN_HIT_RATE


def test_the_state_of_mcp_harness_already_leaves_the_tier_out() -> None:
    """The harness reads `engine.run_scan`, which the tier never touches, and keeps its own
    set, so results.json and the report do not move."""
    spec = importlib.util.spec_from_file_location("tiers_run_report", RESULTS.parent / "run_report.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert tiers.ADVISORY <= module._ADVISORY_RULES
    assert tiers.ADVISORY <= set(json.loads(RESULTS.read_text(encoding="utf-8"))["excluded_advisory_rules"])


def test_hide_advisory_drops_and_counts_keeping_the_rest_in_order() -> None:
    other = make_finding("AAK-MCP-005", ".mcp.json", "npx", 3)
    found = [make_finding(ATTEST, ".mcp.json", "a", 2), other, make_finding(ATTEST, ".mcp.json", "b", 7)]
    result = ScanResult(findings=list(found))
    assert tiers.hide_advisory(result) == 2
    assert result.findings == [other] and result.advisory_hidden == 2


@pytest.mark.parametrize(("include", "rules"), [(True, None), (False, [ATTEST]), (False, ["AAK-MCP-005", ATTEST])])
def test_hide_advisory_keeps_everything_when_asked(include: bool, rules: list[str] | None) -> None:
    findings = [make_finding(ATTEST, ".mcp.json", "a", 2), make_finding("AAK-MCP-005", ".mcp.json", "npx", 3)]
    result = ScanResult(findings=findings)
    assert tiers.hide_advisory(result, include=include, rules=rules) == 0
    assert result.findings is findings and result.advisory_hidden == 0


def test_the_engine_still_reports_the_rule(tmp_path: Path) -> None:
    """Stand-downs, the harness, `aak score` and the one-file checks read this."""
    result = run_scan(_project(tmp_path, ATTEST_ONLY))
    assert [f.rule_id for f in result.findings] == [ATTEST]
    assert result.advisory_hidden == 0


# ---- aak scan --------------------------------------------------------------------------


_FORMATS = [["--format", "json"], ["--format", "sarif"], ["--format", "compact"], [], ["--quiet"],
            ["--owasp-report"], ["--score"]]


@pytest.mark.parametrize("fmt", _FORMATS, ids=lambda f: " ".join(f) or "console")
def test_include_advisory_output_is_byte_identical_to_todays(
    tmp_path: Path, frozen: Callable[[Path], ScanResult], monkeypatch: pytest.MonkeyPatch, fmt: list[str],
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1766223000")  # the SARIF's start and end times, the same both runs
    root = _project(tmp_path / "p", MIXED)
    frozen(root)
    summary_with, summary_today = tmp_path / "with.md", tmp_path / "today.md"
    shown = _invoke(str(root), *fmt, "--include-advisory", "--pr-summary-out", str(summary_with))
    monkeypatch.setattr(tiers, "ADVISORY", frozenset())
    today = _invoke(str(root), *fmt, "--pr-summary-out", str(summary_today))
    assert shown == today
    assert summary_with.read_bytes() == summary_today.read_bytes()
    assert ATTEST in shown[1] or fmt == ["--owasp-report"]
    # Nothing new is written when nothing was hidden, so "today" above is the
    # output from before the tier, not the same new key on both sides.
    for text in (*shown[1:], summary_with.read_text(encoding="utf-8")):
        assert "advisoryHidden" not in text and "advisory finding" not in text


def test_by_default_the_reports_hide_the_findings_and_say_how_many(
    tmp_path: Path, frozen: Callable[[Path], ScanResult],
) -> None:
    root = _project(tmp_path / "p", MIXED)
    base = frozen(root)
    attest = sum(1 for f in base.findings if f.rule_id == ATTEST)
    others = sorted((f.rule_id, f.line_number) for f in base.findings if f.rule_id != ATTEST)
    assert attest == 3 and others

    # `--severity info`: AAK-MCP-001 is INFO from the config alone, below the default floor.
    _, out, _ = _invoke(str(root), "--format", "json", "--fail-on", "none", "--severity", "info")
    doc = json.loads(out)
    assert doc["summary"]["advisoryHidden"] == attest
    assert doc["summary"]["total"] == len(others)
    assert sorted((f["ruleId"], f["lineNumber"]) for f in doc["findings"]) == others

    _, out, _ = _invoke(str(root), "--format", "sarif", "--fail-on", "none")
    run = json.loads(out)["runs"][0]
    assert run["properties"]["advisoryHidden"] == attest
    assert ATTEST not in {r["ruleId"] for r in run["results"]}

    line = f"{attest} advisory findings hidden (posture checks that fire on nearly every config)"
    _, out, err = _invoke(str(root), "--fail-on", "none")
    assert line in out and ATTEST not in out and line not in err

    _, out, _ = _invoke(str(root), "--format", "compact", "--fail-on", "none")
    assert any(line in note for note in json.loads(out)["notes"])

    summary = tmp_path / "summary.md"
    _invoke(str(root), "--format", "json", "--fail-on", "none", "--pr-summary-out", str(summary))
    text = summary.read_text(encoding="utf-8")
    assert line in text and ATTEST not in text


@pytest.mark.parametrize("args", [["--quiet"], ["--owasp-report"], ["--compliance", "soc2"]])
def test_a_report_without_the_count_says_it_on_stderr(
    tmp_path: Path, frozen: Callable[[Path], ScanResult], args: list[str],
) -> None:
    root = _project(tmp_path / "p", ATTEST_ONLY)
    frozen(root)
    _, out, err = _invoke(str(root), *args)
    assert "1 advisory finding hidden" in err and "1 advisory finding hidden" not in out


def test_the_score_is_computed_without_the_hidden_findings(
    tmp_path: Path, frozen: Callable[[Path], ScanResult],
) -> None:
    root = _project(tmp_path / "p", ATTEST_ONLY)
    frozen(root)
    _, hidden, _ = _invoke(str(root), "--format", "json", "--score")
    _, shown, _ = _invoke(str(root), "--format", "json", "--score", "--include-advisory")
    assert json.loads(hidden)["score"] == 100
    assert json.loads(shown)["score"] < 100


def test_naming_the_rule_in_rules_shows_it(tmp_path: Path) -> None:
    root = _project(tmp_path / "p", ATTEST_ONLY)
    _, out, _ = _invoke(str(root), "--format", "json", "--rules", ATTEST)
    doc = json.loads(out)
    assert [f["ruleId"] for f in doc["findings"]] == [ATTEST]
    assert "advisoryHidden" not in doc["summary"]


@pytest.mark.parametrize(("config", "shown"), [("include-advisory: true\n", True),
                                               ("include-advisory: false\n", False),
                                               (f"rules:\n  - {ATTEST}\n", True)])
def test_the_config_file_can_show_them(tmp_path: Path, config: str, shown: bool) -> None:
    root = _project(tmp_path / "p", ATTEST_ONLY)
    (root / ".agent-audit-kit.yml").write_text(config, encoding="utf-8")
    _, out, err = _invoke(str(root), "--format", "json")
    doc = json.loads(out)
    assert ([f["ruleId"] for f in doc["findings"]] == [ATTEST]) is shown
    assert ("advisoryHidden" in doc["summary"]) is not shown
    assert "Warning" not in err


@pytest.mark.parametrize("gate", [[], ["--fail-on", "high"], ["--ci"]])
def test_the_gate_is_unaffected_at_high_and_above(
    tmp_path: Path, frozen: Callable[[Path], ScanResult], monkeypatch: pytest.MonkeyPatch, gate: list[str],
) -> None:
    """The tier holds nothing above MEDIUM, so the default gate and --ci decide as before."""
    root = _project(tmp_path / "p", MIXED)
    frozen(root)
    monkeypatch.chdir(tmp_path)
    hidden, _, _ = _invoke(str(root), *gate)
    shown, _, _ = _invoke(str(root), *gate, "--include-advisory")
    assert hidden == shown == 1


def test_a_hidden_finding_does_not_reach_a_lower_gate(tmp_path: Path, frozen: Callable[[Path], ScanResult]) -> None:
    root = _project(tmp_path / "p", ATTEST_ONLY)
    frozen(root)
    assert _invoke(str(root), "--fail-on", "medium")[0] == 0
    code, _, err = _invoke(str(root), "--fail-on", "medium", "--include-advisory")
    assert code == 1 and ATTEST in err


def test_a_baseline_holds_the_advisory_findings_too(tmp_path: Path) -> None:
    """Suppression runs first, so `--include-advisory` with the baseline reopens nothing."""
    root = _project(tmp_path / "p", ATTEST_ONLY)
    baseline = root / ".aak-baseline.json"
    assert _invoke(str(root), "--create-baseline", str(baseline))[0] == 0
    assert ATTEST in baseline.read_text(encoding="utf-8")
    _, out, _ = _invoke(str(root), "--format", "json", "--baseline", str(baseline), "--include-advisory")
    doc = json.loads(out)
    assert doc["findings"] == [] and doc["summary"]["suppressed"] == 1


# ---- The MCP server's aak_scan_project, which is aak scan with the project's config --------


@pytest.mark.parametrize(("config", "hidden"), [(None, 1), ("include-advisory: true\n", 0)])
def test_the_mcp_scan_tool_follows_aak_scan(tmp_path: Path, config: str | None, hidden: int) -> None:
    root = _project(tmp_path / "p", ATTEST_ONLY)
    if config:
        (root / ".agent-audit-kit.yml").write_text(config, encoding="utf-8")
    doc = tools.scan_project(tools.ToolContext(root=root.resolve()), {"path": "."})
    assert doc["counts"]["medium"] == 1 - hidden
    assert any("advisory finding hidden" in note for note in doc["notes"]) is bool(hidden)
