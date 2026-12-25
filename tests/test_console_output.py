"""The console report links each finding to its rule and rolls a long report up by rule.

Only SARIF carried a rule's help page, so a console reader had no way from a
finding to its explanation; and a scan of `examples/` printed some 1,400 lines,
one eight-line block per finding, with nothing saying which rules the findings
came from. Each finding's rule id is now a link to its page (an OSC 8 hyperlink
in a terminal, a `Docs:` line elsewhere), above 50 findings the report prints
one block per rule with a line per finding, and the Summary lists the rules
with the most findings.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.models import ScanResult
from agent_audit_kit.output import console
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.links import help_uri
from agent_audit_kit.scanners._helpers import make_finding

REPO_ROOT = Path(__file__).resolve().parent.parent

OSC8 = "\033]8;;"


def _findings(n: int, rules: tuple[str, ...] = ("AAK-TRANSPORT-001", "AAK-MCP-007", "AAK-SECRET-004")) -> ScanResult:
    """`n` findings spread over `rules` in turn, one per line of a config."""
    return ScanResult(findings=[
        make_finding(rules[i % len(rules)], ".mcp.json", f"evidence {i}", line_number=i + 1)
        for i in range(n)
    ])


@pytest.fixture
def plain(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(console, "_HYPERLINKS", False)


@pytest.fixture
def linked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(console, "_HYPERLINKS", True)


# ---------------------------------------------------------------------------
# The rule's page on every finding
# ---------------------------------------------------------------------------


def test_without_hyperlinks_a_docs_line_follows_the_fix(plain: None) -> None:
    text = console.format_results(_findings(1))
    assert OSC8 not in text
    lines = text.splitlines()
    fix = next(i for i, line in enumerate(lines) if line.strip().startswith("Fix:"))
    assert lines[fix + 1] == f"    Docs: {help_uri('AAK-TRANSPORT-001')}"


def test_with_hyperlinks_the_rule_id_is_the_link(linked: None) -> None:
    text = console.format_results(_findings(1))
    url = help_uri("AAK-TRANSPORT-001")
    assert f"{OSC8}{url}\033\\AAK-TRANSPORT-001{OSC8}\033\\" in text
    assert "Docs:" not in text


def test_an_id_the_registry_does_not_hold_gets_no_link(plain: None) -> None:
    result = _findings(1)
    result.findings[0].rule_id = "AAK-NOT-A-RULE-999"
    assert "Docs:" not in console.format_results(result)


# ---------------------------------------------------------------------------
# The layout: by severity up to 50 findings, by rule above
# ---------------------------------------------------------------------------


def test_auto_keeps_one_block_per_finding_at_50(plain: None) -> None:
    text = console.format_results(_findings(console.ROLLUP_THRESHOLD))
    assert "grouped by rule" not in text
    assert text.count("Location:") == 50
    assert "Top rules" not in text


def test_auto_groups_by_rule_at_51(plain: None) -> None:
    text = console.format_results(_findings(console.ROLLUP_THRESHOLD + 1))
    assert "51 findings, grouped by rule (more than 50); --group-by severity shows one block per finding." in text
    assert "Location:" not in text
    # Fix and Docs once per rule, not once per finding.
    assert text.count("Fix:") == 3
    assert text.count("Docs:") == 3
    assert "AAK-TRANSPORT-001  " in text and "(17 findings)" in text
    assert "    .mcp.json:1  evidence 0" in text


def test_rules_are_ordered_by_severity_then_count_then_id(plain: None) -> None:
    findings = _findings(4, ("AAK-MCP-007",)).findings + _findings(2, ("AAK-TRANSPORT-001",)).findings
    findings += _findings(3, ("AAK-SECRET-004",)).findings
    text = console.format_results(ScanResult(findings=findings), group_by="rule")
    headers = [line.split()[0] for line in text.splitlines() if line.startswith("AAK-")]
    severities = {rid: RULES[rid].severity.numeric() for rid in headers}
    assert [severities[h] for h in headers] == sorted(severities.values(), reverse=True)


def test_explicit_layouts_override_the_count(plain: None) -> None:
    small = console.format_results(_findings(3), group_by="rule")
    assert "3 findings, grouped by rule; --group-by severity shows one block per finding." in small
    big = console.format_results(_findings(60), group_by="severity")
    assert big.count("Location:") == 60
    assert "Top rules (3 of 3):" in big, "the Summary rolls up above 50 in either layout"


def test_top_rules_lists_the_most_frequent_first(plain: None) -> None:
    rules = tuple(f"AAK-MCP-{n:03d}" for n in range(2, 14))
    findings = [make_finding(r, "x.json", "e", line_number=1) for i, r in enumerate(rules) for _ in range(i + 1)]
    text = console.format_results(ScanResult(findings=findings))
    top = text.split("Top rules (10 of 12):\n", 1)[1].split("\n\n", 1)[0].splitlines()
    assert [line.split()[0] for line in top] == list(reversed(rules))[:10]
    assert top[0].split()[1] == "12"


def test_evidence_is_cut_on_a_rule_layout_line(plain: None) -> None:
    result = _findings(1)
    result.findings[0].evidence = "x" * 500
    line = next(ln for ln in console.format_results(result, group_by="rule").splitlines() if ".mcp.json:1" in ln)
    assert line.endswith("x...")
    assert len(line.strip().split("  ", 1)[1]) == console.EVIDENCE_WIDTH


def test_quiet_keeps_the_layout_without_the_note(plain: None) -> None:
    text = console.format_results(_findings(60), quiet=True)
    assert "grouped by rule" not in text and "Summary" not in text
    assert text.count("Fix:") == 3


def test_verbose_shows_a_fingerprint_on_each_line(plain: None, tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text("\n".join(f"line {i}" for i in range(60)), encoding="utf-8")
    text = console.format_results(_findings(60), project_root=tmp_path, fingerprints=True)
    assert text.count("fingerprint ") == 60


# ---------------------------------------------------------------------------
# The footer
# ---------------------------------------------------------------------------


def test_tips_name_rule_show_for_the_first_rule_shown(plain: None) -> None:
    text = console.format_results(_findings(60))
    assert "\U0001f4a1 Explain a finding: aak rule show AAK-TRANSPORT-001" in text
    assert "Accept a finding: an aak-ignore comment, a waiver or --create-baseline" in text
    assert "how-to/suppress-and-baseline/" in text
    severity_layout = console.format_results(ScanResult(findings=_findings(3).findings[::-1]))
    assert "aak rule show AAK-TRANSPORT-001" in severity_layout, "the CRITICAL rule prints first"
    assert "List the rules: aak rule list" in console.format_results(ScanResult())


# ---------------------------------------------------------------------------
# Through the CLI
# ---------------------------------------------------------------------------


def _scan(path: Path, *args: str) -> str:
    result = CliRunner().invoke(cli, ["scan", str(path), "--fail-on", "none", *args])
    assert result.exit_code == 0, result.output
    return result.output


def test_the_cli_passes_group_by(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"api": {"url": "http://mcp.example.invalid/api"}}}), encoding="utf-8",
    )
    assert "grouped by rule;" in _scan(tmp_path, "--group-by", "rule")
    assert "grouped by rule" not in _scan(tmp_path)


def test_examples_roll_up_to_under_half_the_lines() -> None:
    """The scan the gap report measured: `aak scan examples/`."""
    examples = REPO_ROOT / "examples"
    rolled = _scan(examples).splitlines()
    full = _scan(examples, "--group-by", "severity").splitlines()
    assert any("grouped by rule (more than 50)" in line for line in rolled)
    assert len(rolled) * 2 < len(full), (len(rolled), len(full))
    headers = [i for i, line in enumerate(rolled) if line.startswith("AAK-") and "finding" in line]
    assert headers and all(rolled[i + 2].startswith("    Docs: https://") for i in headers)
