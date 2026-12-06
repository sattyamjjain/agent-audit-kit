"""`waivers` in `.agent-audit-kit.yml`: owner, reason and a required end date.

Dates are injected (`today=`) below the CLI, so no test depends on the
calendar; the CLI tests use 2000-01-01 (long expired) and 2099-12-31.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from agent_audit_kit.commands.scan import scan_cmd
from agent_audit_kit.models import ScanResult
from agent_audit_kit.sarif.fingerprints import LineCache, partial_fingerprint
from agent_audit_kit.scanners._helpers import make_finding
from agent_audit_kit.suppression import SuppressionSettings, apply_suppressions
from agent_audit_kit.suppression.baseline import Baseline, finding_key
from agent_audit_kit.suppression.waivers import parse_waivers

TODAY = date(2030, 6, 15)
RULE = "AAK-MCP-009"


def _waiver(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {"rule": RULE, "reason": "lab box", "owner": "sec@example.com", "expires": "2030-12-31"}
    entry.update(overrides)
    return {k: v for k, v in entry.items() if v is not None}


def _apply(root: Path, findings: list, waivers: list[dict[str, Any]], **kwargs: Any) -> ScanResult:
    result = ScanResult(findings=list(findings))
    settings = SuppressionSettings(waivers=parse_waivers(waivers), today=kwargs.pop("today", TODAY), **kwargs)
    apply_suppressions(result, root, settings, narrowed=kwargs.get("narrowed", False))
    return result


# ---------------------------------------------------------------------------
# Parsing: every problem names the entry, and `aak scan` exits 2
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "waivers, message",
    [
        ({"rule": RULE}, "waivers must be a list"),
        (["AAK-MCP-009"], "waivers[0]: each waiver must be a mapping"),
        ([_waiver(), _waiver(owner=None)], "waivers[1]: missing owner"),
        ([_waiver(expires=None)], "waivers[0]: missing expires"),
        ([_waiver(reason="")], "waivers[0]: missing reason"),
        ([_waiver(scope="all")], "waivers[0]: unknown key(s) scope"),
        ([_waiver(expires="31/12/2030")], "waivers[0]: expires must be a date written YYYY-MM-DD"),
        ([_waiver(expires="2030-02-30")], "waivers[0]: expires must be a date"),
        ([_waiver(rule="AAK-NOT-A-RULE-999")], "is not a rule id this release knows"),
        ([_waiver(rule="AAK-WINDSURF-001")], "AAK-WINDSURF-001 was retired in"),
        ([_waiver(fingerprint="xyz")], "fingerprint must be 12 to 64 lowercase hex"),
        ([_waiver(fingerprint="abc123")], "fingerprint must be 12 to 64 lowercase hex"),
        ([_waiver(fingerprint="ABCDEF0123456789")], "fingerprint must be 12 to 64 lowercase hex"),
    ],
)
def test_a_malformed_waiver_exits_2_naming_the_entry(tmp_path: Path, waivers: object, message: str) -> None:
    (tmp_path / ".agent-audit-kit.yml").write_text(yaml.safe_dump({"waivers": waivers}), encoding="utf-8")
    invoked = CliRunner().invoke(scan_cmd, [str(tmp_path), "--no-step-summary"])
    assert invoked.exit_code == 2, invoked.output
    assert message in invoked.output


def test_an_unquoted_all_digit_fingerprint_is_explained(tmp_path: Path) -> None:
    """YAML reads `fingerprint: 123456789012` as an integer."""
    text = f"waivers:\n  - rule: {RULE}\n    fingerprint: 123456789012\n    reason: r\n    owner: o\n    expires: 2030-12-31\n"
    (tmp_path / ".agent-audit-kit.yml").write_text(text, encoding="utf-8")
    invoked = CliRunner().invoke(scan_cmd, [str(tmp_path), "--no-step-summary"])
    assert invoked.exit_code == 2
    assert "write it in quotes" in invoked.output


def test_a_yaml_date_and_a_quoted_date_both_parse() -> None:
    unquoted = yaml.safe_load(f"- rule: {RULE}\n  reason: r\n  owner: o\n  expires: 2030-12-31\n")
    assert parse_waivers(unquoted)[0].expires == date(2030, 12, 31)
    assert parse_waivers([_waiver(expires="2030-12-31")])[0].expires == date(2030, 12, 31)


def test_waiver_sources_are_numbered_from_zero() -> None:
    waivers = parse_waivers([_waiver(), _waiver(ticket=1234)])
    assert [w.label for w in waivers] == [".agent-audit-kit.yml waivers[0]", ".agent-audit-kit.yml waivers[1]"]
    assert waivers[1].ticket == "1234"


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def _findings() -> list:
    return [
        make_finding(RULE, ".mcp.json", "e", 3),
        make_finding(RULE, "sub/.mcp.json", "e", 4),
        make_finding(RULE, "sub/deep/.vscode/mcp.json", "e", 5),
        make_finding("AAK-MCP-018", ".mcp.json", "e", 3),
    ]


@pytest.mark.parametrize(
    "path, suppressed",
    [
        (None, [".mcp.json", "sub/.mcp.json", "sub/deep/.vscode/mcp.json"]),
        (".mcp.json", [".mcp.json"]),
        ("./.mcp.json", [".mcp.json"]),
        ("sub/", ["sub/.mcp.json", "sub/deep/.vscode/mcp.json"]),
        ("sub/*/.vscode/*.json", ["sub/deep/.vscode/mcp.json"]),
        ("**/mcp.json", ["sub/deep/.vscode/mcp.json"]),
    ],
    ids=["rule-wide", "exact", "dot-slash", "directory", "glob", "glob-any-depth"],
)
def test_a_waiver_matches_by_rule_and_path(tmp_path: Path, path: str | None, suppressed: list[str]) -> None:
    result = _apply(tmp_path, _findings(), [_waiver(path=path)])
    assert [f.file_path for f in result.suppressed] == suppressed
    assert all(f.rule_id == RULE for f in result.suppressed)
    assert "AAK-MCP-018" in {f.rule_id for f in result.findings}


def test_a_fingerprint_prefix_picks_one_line(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text('{\n "a": "http://10.0.0.5"\n ,"b": "http://10.0.0.6"\n}\n', encoding="utf-8")
    first, second = make_finding(RULE, ".mcp.json", "e", 2), make_finding(RULE, ".mcp.json", "e", 3)
    prefix = partial_fingerprint(first, LineCache(tmp_path))[:12]
    result = _apply(tmp_path, [first, second], [_waiver(fingerprint=prefix)])
    assert [f.line_number for f in result.suppressed] == [2]
    assert [f.line_number for f in result.findings] == [3]


def test_an_edited_line_reopens_its_fingerprint_waiver(tmp_path: Path) -> None:
    target = tmp_path / ".mcp.json"
    target.write_text('{\n "a": "http://10.0.0.5"\n}\n', encoding="utf-8")
    finding = make_finding(RULE, ".mcp.json", "e", 2)
    prefix = partial_fingerprint(finding, LineCache(tmp_path))[:16]
    target.write_text('{\n "a": "http://10.0.0.7"\n}\n', encoding="utf-8")
    result = _apply(tmp_path, [make_finding(RULE, ".mcp.json", "e", 2)], [_waiver(fingerprint=prefix)])
    assert result.findings and not result.suppressed


# ---------------------------------------------------------------------------
# Expiry
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "today, open_",
    [(date(2030, 12, 31), False), (date(2031, 1, 1), True)],
    ids=["valid-on-the-day", "reopened-the-day-after"],
)
def test_a_waiver_is_valid_through_its_expires_day(tmp_path: Path, today: date, open_: bool) -> None:
    result = _apply(tmp_path, [make_finding(RULE, ".mcp.json", "e", 3)], [_waiver()], today=today)
    assert bool(result.findings) is open_
    if open_:
        reopened = result.findings[0].suppression
        assert reopened is not None and (reopened.kind, reopened.status) == ("waiver", "rejected")
        assert reopened.owner == "sec@example.com" and reopened.expires == "2030-12-31"


def test_an_expired_waiver_beats_an_inline_comment_and_the_baseline(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1  # aak-ignore: AAK-MCP-009 also accepted here\n", encoding="utf-8")
    finding = make_finding(RULE, "a.py", "e", 1)
    cache = LineCache(tmp_path)
    baseline = Baseline("b.json", {finding_key(finding, cache): 1})
    result = _apply(tmp_path, [finding], [_waiver(expires="2030-01-01")], baseline=baseline)
    assert result.findings and result.findings[0].suppression.status == "rejected"
    assert "waiver-expired" in {n.kind for n in result.notices}


def test_an_active_waiver_beats_an_expired_one_for_the_same_finding(tmp_path: Path) -> None:
    finding = make_finding(RULE, ".mcp.json", "e", 3)
    result = _apply(tmp_path, [finding], [_waiver(expires="2030-01-01"), _waiver(expires="2030-12-31", reason="renewed")])
    assert [f.suppression.justification for f in result.suppressed] == ["renewed"]


# ---------------------------------------------------------------------------
# Notices
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "expires, kind",
    [("2030-06-01", "waiver-expired"), ("2030-06-29", "waiver-expiring"), ("2031-06-16", "waiver-long")],
)
def test_the_dated_notices(tmp_path: Path, expires: str, kind: str) -> None:
    result = _apply(tmp_path, [make_finding(RULE, ".mcp.json", "e", 3)], [_waiver(expires=expires)])
    assert [n.kind for n in result.notices] == [kind]
    assert result.notices[0].level == ("warning" if kind == "waiver-expired" else "note")


def test_neither_dated_notice_within_the_window(tmp_path: Path) -> None:
    result = _apply(tmp_path, [make_finding(RULE, ".mcp.json", "e", 3)], [_waiver(expires="2031-06-15")])
    assert result.notices == []


def test_an_unused_waiver_is_noted_unless_the_run_was_narrowed(tmp_path: Path) -> None:
    unmatched = [_waiver(path="elsewhere.json")]
    full = _apply(tmp_path, [make_finding(RULE, ".mcp.json", "e", 3)], unmatched)
    assert [n.kind for n in full.notices] == ["waiver-unused"]
    result = ScanResult(findings=[make_finding(RULE, ".mcp.json", "e", 3)])
    apply_suppressions(result, tmp_path, SuppressionSettings(waivers=parse_waivers(unmatched), today=TODAY), narrowed=True)
    assert result.notices == []


def _write_vulnerable(root: Path, waivers: list[dict[str, Any]], **config: Any) -> None:
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": {"s": {"url": "http://10.0.0.5:3000/mcp"}}}), encoding="utf-8")
    (root / ".agent-audit-kit.yml").write_text(yaml.safe_dump({"waivers": waivers, **config}), encoding="utf-8")


def test_under_rules_an_unused_waiver_is_not_noted(tmp_path: Path, split_runner: CliRunner) -> None:
    _write_vulnerable(tmp_path, [_waiver(expires="2099-12-31"), _waiver(rule="AAK-MCP-018", expires="2099-12-31")])
    invoked = split_runner.invoke(
        scan_cmd, [str(tmp_path), "--rules", RULE, "--format", "json", "--fail-on", "none", "--no-step-summary"],
    )
    doc = json.loads(invoked.stdout)
    assert {n["kind"] for n in doc.get("notices", [])} == {"waiver-long"}


def test_through_the_cli_a_waiver_suppresses_and_an_expired_one_reopens(tmp_path: Path, split_runner: CliRunner) -> None:
    for expires, open_ in (("2099-12-31", False), ("2000-01-01", True)):
        _write_vulnerable(tmp_path, [_waiver(expires=expires, ticket="SEC-1234")])
        invoked = split_runner.invoke(
            scan_cmd, [str(tmp_path), "--rules", RULE, "--format", "json", "--fail-on", "high", "--no-step-summary"],
        )
        assert invoked.exit_code == (1 if open_ else 0), invoked.output
        doc = json.loads(invoked.stdout)
        if open_:
            reopened = next(f for f in doc["findings"] if f["ruleId"] == RULE)
            assert reopened["suppression"]["status"] == "rejected"
            assert "waiver-expired" in {n["kind"] for n in doc["notices"]}
            assert "WARNING: .agent-audit-kit.yml waivers[0] (AAK-MCP-009) expired on 2000-01-01" in invoked.stderr
        else:
            waived = next(f for f in doc["suppressedFindings"] if f["ruleId"] == RULE)
            assert waived["suppression"] == {
                "kind": "waiver", "status": "accepted", "justification": "lab box",
                "source": ".agent-audit-kit.yml waivers[0]", "owner": "sec@example.com",
                "expires": "2099-12-31", "ticket": "SEC-1234",
            }
