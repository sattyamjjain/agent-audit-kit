"""`aak scan --max-scan-time`: a scan's time budget ends in an INCOMPLETE result.

Once the budget is spent no scanner starts, and one still running stops at its
next bounded read (`_helpers.read_bytes_capped` raises `ScanTimeSpent`). Each
is one INFO AAK-INTERNAL-SCANNER-FAIL finding with `TimeBudget` evidence, and
none of a stopped scanner's findings is reported: a budget never drops a
finding in silence, and never reports a scanner that did not finish as if it
had. The scanners here are stand-ins whose timing the test controls.
"""

from __future__ import annotations

import dataclasses
import re
import time
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit import engine
from agent_audit_kit.cli import cli
from agent_audit_kit.commands import _common
from agent_audit_kit.commands._config_keys import DEFAULT_MAX_SCAN_TIME, get
from agent_audit_kit.custom_rules import evaluate, load_rule_file
from agent_audit_kit.models import INCOMPLETE_RULE_IDS, SCANNER_FAIL_RULE_ID, Finding, ScanResult
from agent_audit_kit.scanners import _helpers
from agent_audit_kit.scanners._helpers import ScanTimeSpent, make_finding, read_bytes_capped

REPO = Path(__file__).resolve().parent.parent
SHOWN_RULE = "AAK-MCP-001"
BUDGET = 0.25


def _finding(name: str) -> Finding:
    return make_finding(SHOWN_RULE, file_path=f"{name}.json", line_number=1, evidence=name)


def _scanner(name: str, ran: list[str], *, sleep: float = 0.0, catch: bool = False) -> Any:
    """A stand-in that sleeps, then reads a file, then reports one finding."""

    def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
        ran.append(name)
        time.sleep(sleep)
        target = project_root / "a.json"
        if catch:
            # A scanner's own broad handlers must not swallow the stop.
            try:
                read_bytes_capped(target, 1000)
            except Exception:  # noqa: BLE001 - catching everything is the point of the test
                pass
        else:
            read_bytes_capped(target, 1000)
        return [_finding(name)], {"a.json"}

    return scan


@pytest.fixture
def stand_ins(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    (tmp_path / "a.json").write_text("{}", encoding="utf-8")
    template = engine._get_registry(strict_loading=True)[0]

    def install(*specs: tuple[str, dict[str, Any]], registry_delay: float = 0.0) -> list[str]:
        ran: list[str] = []
        registry = [
            dataclasses.replace(template, name=name, scan_fn=_scanner(name, ran, **kw), kwargs_keys=[])
            for name, kw in specs
        ]

        def fake_registry(strict_loading: bool = False, only_modules: Any = None) -> list[Any]:
            time.sleep(registry_delay)
            return registry

        monkeypatch.setattr(engine, "_get_registry", fake_registry)
        return ran

    return install


def _budget_findings(result: ScanResult) -> dict[str, str]:
    out = {}
    for f in result.findings:
        if f.rule_id == SCANNER_FAIL_RULE_ID and "error=TimeBudget:" in (f.evidence or ""):
            name = re.match(r"scanner='([^']+)'", f.evidence or "")
            assert name is not None
            out[name.group(1)] = f.evidence or ""
    return out


def test_a_scanner_running_when_the_budget_ends_stops_and_the_rest_do_not_start(
    stand_ins: Any, tmp_path: Path
) -> None:
    ran = stand_ins(("first", {}), ("slow", {"sleep": BUDGET * 2}), ("late", {}))
    result = engine.run_scan(tmp_path, time_budget=BUDGET)
    assert ran == ["first", "slow"]
    assert [f.evidence for f in result.findings if f.rule_id == SHOWN_RULE] == ["first"]
    stopped = _budget_findings(result)
    assert set(stopped) == {"slow", "late"}
    assert "stopped before it finished, so none of its findings are reported" in stopped["slow"]
    assert "error=TimeBudget: not run:" in stopped["late"]
    assert f"time budget of {BUDGET:g} s (--max-scan-time)" in stopped["late"]
    assert result.failed_scanners == ["slow", "late"]
    assert SCANNER_FAIL_RULE_ID in INCOMPLETE_RULE_IDS
    assert all(f.file_path == "<scanner>" and f.severity.name == "INFO" for f in result.scanner_failures)


def test_the_stop_is_no_exception_a_scanner_can_catch(stand_ins: Any, tmp_path: Path) -> None:
    assert issubclass(ScanTimeSpent, BaseException) and not issubclass(ScanTimeSpent, Exception)
    stand_ins(("catcher", {"sleep": BUDGET * 2, "catch": True}))
    result = engine.run_scan(tmp_path, time_budget=BUDGET)
    assert set(_budget_findings(result)) == {"catcher"}
    assert not [f for f in result.findings if f.rule_id == SHOWN_RULE]


def test_a_scan_rule_filter_keeps_the_record(stand_ins: Any, tmp_path: Path) -> None:
    stand_ins(("slow", {"sleep": BUDGET * 2}))
    result = engine.run_scan(tmp_path, time_budget=BUDGET, rules=["AAK-SECRET-001"])
    assert set(_budget_findings(result)) == {"slow"}


@pytest.mark.parametrize("budget", [None, 0])
def test_no_budget_runs_every_scanner_to_the_end(stand_ins: Any, tmp_path: Path, budget: float | None) -> None:
    ran = stand_ins(("first", {}), ("slow", {"sleep": BUDGET * 2}), ("late", {}))
    result = engine.run_scan(tmp_path, time_budget=budget)
    assert ran == ["first", "slow", "late"]
    assert not result.scanner_failures
    assert sorted(f.evidence for f in result.findings if f.rule_id == SHOWN_RULE) == ["first", "late", "slow"]


def test_the_budget_counts_from_the_first_scanner_not_from_loading_them(stand_ins: Any, tmp_path: Path) -> None:
    ran = stand_ins(("first", {}), registry_delay=BUDGET * 2)
    result = engine.run_scan(tmp_path, time_budget=BUDGET)
    assert ran == ["first"] and not result.scanner_failures


def test_the_deadline_holds_only_inside_its_block(tmp_path: Path) -> None:
    target = tmp_path / "a.json"
    target.write_text("{}", encoding="utf-8")
    with _helpers.scan_deadline(time.monotonic() - 1):
        with pytest.raises(ScanTimeSpent):
            read_bytes_capped(target, 1000)
        with _helpers.scan_deadline(None):
            assert read_bytes_capped(target, 1000) == b"{}"
    assert read_bytes_capped(target, 1000) == b"{}"


def test_custom_rules_the_budget_stops_are_reported_too(
    monkeypatch: pytest.MonkeyPatch, stand_ins: Any, tmp_path: Path
) -> None:
    rule_file = tmp_path / "rules.yml"
    rule_file.write_text(
        "schemaVersion: custom-rules-v1\n"
        "rules:\n"
        "  - id: CUSTOM-ACME-NPX-001\n"
        "    title: npx launch\n"
        "    severity: high\n"
        "    target: mcp-server\n"
        "    remediation: Pin it.\n"
        "    match: { path: command, equals: npx }\n"
        "    message: server {name} runs npx\n",
        encoding="utf-8",
    )
    rules = load_rule_file(rule_file)
    real_run = evaluate.run

    def slow_run(*args: Any, **kwargs: Any) -> Any:
        time.sleep(BUDGET * 2)
        read_bytes_capped(tmp_path / "a.json", 1000)
        return real_run(*args, **kwargs)

    monkeypatch.setattr(evaluate, "run", slow_run)
    stand_ins(("first", {}))
    result = engine.run_scan(tmp_path, time_budget=BUDGET, custom_rules=rules)
    assert set(_budget_findings(result)) == {evaluate.SCANNER_NAME}
    assert "stopped before it finished" in _budget_findings(result)[evaluate.SCANNER_NAME]

    stand_ins(("slow", {"sleep": BUDGET * 2}))
    result = engine.run_scan(tmp_path, time_budget=BUDGET, custom_rules=rules)
    assert set(_budget_findings(result)) == {"slow", evaluate.SCANNER_NAME}
    assert "error=TimeBudget: not run:" in _budget_findings(result)[evaluate.SCANNER_NAME]


# ---- How `aak scan` sets it -------------------------------------------------------


@pytest.fixture
def budget_seen(monkeypatch: pytest.MonkeyPatch) -> list[float | None]:
    from agent_audit_kit.commands import scan as scan_command

    seen: list[float | None] = []

    def fake_run_scan(*args: Any, time_budget: float | None = None, **kwargs: Any) -> ScanResult:
        seen.append(time_budget)
        return ScanResult()

    monkeypatch.setattr(scan_command, "run_scan", fake_run_scan)
    return seen


@pytest.mark.parametrize(
    ("config", "flags", "expected"),
    [
        ("", [], float(DEFAULT_MAX_SCAN_TIME)),
        ("max-scan-time: 60\n", [], 60),
        ("max-scan-time: 0\n", [], None),
        ("max-scan-time: 60\n", ["--max-scan-time", "5"], 5),
        ("max-scan-time: 60\n", ["--max-scan-time", "0"], None),
        ("", ["--max-scan-time", "0"], None),
    ],
)
def test_the_flag_beats_the_config_which_beats_the_default(
    budget_seen: list[float | None], tmp_path: Path, config: str, flags: list[str], expected: float | None
) -> None:
    if config:
        (tmp_path / ".agent-audit-kit.yml").write_text(config, encoding="utf-8")
    res = CliRunner().invoke(cli, ["scan", str(tmp_path), "--format", "json", *flags])
    assert res.exit_code == 0, res.output
    assert budget_seen == [expected]


@pytest.mark.parametrize("value", ["-1", "'60'", "1.5", "true"])
def test_a_config_value_that_is_not_whole_seconds_is_refused(
    budget_seen: list[float | None], tmp_path: Path, value: str
) -> None:
    (tmp_path / ".agent-audit-kit.yml").write_text(f"max-scan-time: {value}\n", encoding="utf-8")
    res = CliRunner().invoke(cli, ["scan", str(tmp_path), "--format", "json"])
    assert res.exit_code == 2
    assert "max-scan-time in the config must be a whole number of seconds" in res.output
    assert budget_seen == []
    with pytest.raises(ValueError):
        _common._max_scan_time(None, {"max-scan-time": -1})


def test_a_spent_budget_fails_the_scan_as_incomplete(stand_ins: Any, tmp_path: Path) -> None:
    stand_ins(("slow", {"sleep": 1.2}))
    res = CliRunner().invoke(cli, ["scan", str(tmp_path), "--max-scan-time", "1", "--fail-on", "none"])
    assert res.exit_code == 1, res.output
    assert "INCOMPLETE: 1 scanner(s) did not finish every file (a crash, a refused file or the time budget)" in (
        res.output
    )
    assert "error=TimeBudget: stopped before it finished" in res.output
    assert "--max-scan-time sets the budget" in res.output
    passed = CliRunner().invoke(
        cli, ["scan", str(tmp_path), "--max-scan-time", "1", "--fail-on", "none", "--allow-scanner-failure"]
    )
    assert passed.exit_code == 0, passed.output


def test_the_default_is_stated_where_it_is_documented() -> None:
    """The default is a bound a user meets, so every place that states it holds it."""
    assert DEFAULT_MAX_SCAN_TIME == 1800
    key = get("max-scan-time")
    assert key.default == DEFAULT_MAX_SCAN_TIME and key.param == "max_scan_time"
    row = next(line for line in (REPO / "docs" / "cli.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("| `--max-scan-time SECONDS` |"))
    assert f"| `{DEFAULT_MAX_SCAN_TIME}`, else the config's `max-scan-time` |" in row
    res = CliRunner().invoke(cli, ["scan", "--help"])
    assert f"(default {DEFAULT_MAX_SCAN_TIME}; 0: no limit)" in " ".join(res.output.split())
