"""A rule held out of the gate never stands a gating rule's finding down.

`engine.run_scan` drops a finding that another rule's finding covers at or above its
severity (the composition pass and the four passes after it). A held rule
(`rules/gating.py` `HELD`) still reports but fails no build, so when it covered a
gating finding the pass took that finding's gate with it: holding AAK-MCP-003 left
an env literal in `.cursor/mcp.json` with no finding that could fail a build, since
AAK-SECRET-007 stood down for it. Each pass now measures a gating finding against
gating coverers alone (`engine._Cover`).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit import engine
from agent_audit_kit.cli import cli
from agent_audit_kit.models import Category, Finding, Severity
from agent_audit_kit.rules import gating

# The same made-up literal tests/test_state_of_mcp_report.py uses: no provider's format.
_LITERAL = "Zq8RkT3vLmN5pW7xY2bC4dF6gH9jK1sQ0aE3uI5o"
_PAIR = "AAK-MCP-003,AAK-SECRET-007"


def _cursor_config(root: Path) -> Path:
    config = root / ".cursor" / "mcp.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({"mcpServers": {"s": {
        "command": "node", "args": ["server.js"], "env": {"SERVICE_API_KEY": _LITERAL},
    }}}, indent=2), encoding="utf-8")
    return root


def _scan(root: Path, *extra: str) -> tuple[int, dict]:
    res = CliRunner().invoke(cli, ["scan", str(root), "--rules", _PAIR, "--format", "json", *extra])
    out = res.output
    return res.exit_code, json.loads(out[out.index("{"):out.rindex("}") + 1])


@pytest.fixture
def held_mcp_003(monkeypatch: pytest.MonkeyPatch) -> None:
    """AAK-MCP-003 held and AAK-SECRET-007 gating, whatever `HELD` holds today."""
    monkeypatch.setattr(gating, "NOT_GATING", (gating.NOT_GATING | {"AAK-MCP-003"}) - {"AAK-SECRET-007"})


@pytest.mark.usefixtures("held_mcp_003")
def test_the_held_finding_and_the_literal_still_fail_fail_on_medium(tmp_path: Path) -> None:
    code, report = _scan(_cursor_config(tmp_path), "--fail-on", "medium")
    rules = sorted(f["ruleId"] for f in report["findings"])
    assert rules == ["AAK-MCP-003", "AAK-SECRET-007"]
    assert code == 1, "AAK-SECRET-007 must fail --fail-on medium on the literal the held AAK-MCP-003 reports"


@pytest.mark.usefixtures("held_mcp_003")
def test_fail_on_high_does_not_fail_on_the_held_rule_alone(tmp_path: Path) -> None:
    code, _report = _scan(_cursor_config(tmp_path), "--fail-on", "high")
    assert code == 0


def test_a_gating_coverer_still_stands_the_literal_down(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Once AAK-MCP-003 gates again, the literal reports once, as it did before the hold."""
    monkeypatch.setattr(gating, "NOT_GATING", gating.NOT_GATING - {"AAK-MCP-003"})
    code, report = _scan(_cursor_config(tmp_path), "--fail-on", "high")
    assert [f["ruleId"] for f in report["findings"]] == ["AAK-MCP-003"]
    assert code == 1


def _finding(rule_id: str, severity: Severity, evidence: str, path: str = ".cursor/mcp.json",
             category: Category = Category.SECRET_EXPOSURE, line: int | None = 4) -> Finding:
    return Finding(rule_id=rule_id, title=rule_id, description="", severity=severity, category=category,
                   file_path=path, line_number=line, evidence=evidence, remediation="")


def test_a_held_coverer_still_stands_a_held_finding_down(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two findings that both fail no build keep the old rule: report the literal once."""
    monkeypatch.setattr(gating, "NOT_GATING", gating.NOT_GATING | {"AAK-SECRET-007"})
    evidence = "Server 's' env.SERVICE_API_KEY = (hardcoded value)"
    kept = engine._drop_env_literals_mcp_003_reports([
        _finding("AAK-MCP-003", Severity.HIGH, evidence), _finding("AAK-SECRET-007", Severity.MEDIUM, evidence),
    ])
    assert [f.rule_id for f in kept] == ["AAK-MCP-003"]


def test_the_cover_counts_gating_coverers_apart(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gating, "NOT_GATING", frozenset({"HELD-RULE"}))
    cover = engine._Cover()
    cover.add("k", _finding("HELD-RULE", Severity.CRITICAL, ""))
    cover.add("k", _finding("GATING-RULE", Severity.LOW, ""))
    assert cover.level("k", _finding("OTHER-GATING", Severity.MEDIUM, "")) == Severity.LOW.numeric()
    assert cover.level("k", _finding("HELD-RULE", Severity.MEDIUM, "")) == Severity.CRITICAL.numeric()
    assert cover.level("missing", _finding("OTHER-GATING", Severity.MEDIUM, "")) == 0


def test_a_held_finding_does_not_stand_a_composition_chain_down(monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit.scanners.composition import suppression_keys

    chain = _finding("AAK-COMPOSE-001", Severity.HIGH, "chain", path="skills/x/SKILL.md",
                     category=Category.COMPOSITION, line=1)
    keys = list(suppression_keys(chain))
    if not keys:
        pytest.skip("the composition chain keys on nothing here")
    coverer = _finding("AAK-AGENT-001", Severity.CRITICAL, "", path="skills/x/SKILL.md", line=1)
    held = gating.NOT_GATING | {"AAK-AGENT-001"}
    monkeypatch.setattr(gating, "NOT_GATING", held)
    assert [f.rule_id for f in engine._drop_covered_composition_findings([coverer, chain])] == [
        "AAK-AGENT-001", "AAK-COMPOSE-001"]
    monkeypatch.setattr(gating, "NOT_GATING", held - {"AAK-AGENT-001"})
    assert [f.rule_id for f in engine._drop_covered_composition_findings([coverer, chain])] == ["AAK-AGENT-001"]
