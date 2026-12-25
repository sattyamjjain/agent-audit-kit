"""The compact report (`--format compact`): shape, order, caps, redaction and what is left out."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.engine import _data_feeds
from agent_audit_kit.models import ScanResult, Severity
from agent_audit_kit.output.compact import (
    COMPACT_SCHEMA_VERSION,
    EVIDENCE_CHARS,
    FIX_CHARS,
    compact_report,
)
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners._helpers import make_finding

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "schema" / "compact-v1.schema.json"


def _rule(severity: Severity) -> str:
    return next(rid for rid, rule in sorted(RULES.items()) if rule.severity is severity)


def _result(**kw: Any) -> ScanResult:
    findings = [
        make_finding(_rule(Severity.LOW), "b.json", "low one", 9),
        make_finding(_rule(Severity.CRITICAL), "b.json", "critical later file", 2),
        make_finding(_rule(Severity.CRITICAL), "a.json", "critical early line", 5),
        make_finding(_rule(Severity.CRITICAL), "a.json", "critical earlier line", 1),
        make_finding(_rule(Severity.INFO), "a.json", "info", 1),
        make_finding(_rule(Severity.HIGH), "a.json", "high", 3),
    ]
    return ScanResult(findings=findings, data_feeds=_data_feeds(), **kw)


def test_findings_are_worst_first_then_file_line_and_rule() -> None:
    doc = compact_report(_result())
    order = [(f["severity"], f["file"], f["line"]) for f in doc["findings"]]
    assert order == [
        ("critical", "a.json", 1), ("critical", "a.json", 5), ("critical", "b.json", 2),
        ("high", "a.json", 3), ("low", "b.json", 9),
    ]


def test_counts_cover_every_finding_and_the_floor_only_narrows_the_list() -> None:
    doc = compact_report(_result())
    assert doc["counts"] == {"critical": 3, "high": 1, "medium": 0, "low": 1, "info": 1}
    assert (doc["shown"], doc["omitted"]) == (5, 0)
    assert "1 finding(s) below low are counted, not listed" in doc["notes"]
    high = compact_report(_result(), min_severity=Severity.HIGH)
    assert (high["shown"], high["omitted"]) == (4, 0)
    assert high["counts"] == doc["counts"]


def test_the_cap_keeps_the_worst_and_counts_the_rest() -> None:
    doc = compact_report(_result(), max_findings=2)
    assert doc["shown"] == 2 and doc["omitted"] == 3
    assert [f["severity"] for f in doc["findings"]] == ["critical", "critical"]
    assert sum(r["count"] for r in doc["byRule"]) == 5
    assert doc["byRule"][0]["count"] == 3


def test_a_cap_below_one_is_refused() -> None:
    with pytest.raises(ValueError):
        compact_report(_result(), max_findings=0)


def test_evidence_and_fix_are_cut_and_redacted() -> None:
    long = make_finding(_rule(Severity.HIGH), "a.json", "token sk-ant-" + "a" * 40 + " " + "x" * 2000, 1)
    long.remediation = "First sentence here. " + "Second " * 200
    doc = compact_report(ScanResult(findings=[long]))
    finding = doc["findings"][0]
    assert len(finding["evidence"]) <= EVIDENCE_CHARS and finding["evidence"].endswith("...")
    assert "sk-ant-" + "a" * 40 not in finding["evidence"]
    assert finding["fix"] == "First sentence here."
    assert len(finding["fix"]) <= FIX_CHARS


def test_every_finding_links_its_rule_page() -> None:
    doc = compact_report(_result())
    assert all(f["docs"] == f"https://sattyamjjain.github.io/agent-audit-kit/docs/rules/{f['ruleId']}/"
               for f in doc["findings"])


def test_an_incomplete_run_says_so() -> None:
    failure = make_finding("AAK-INTERNAL-SCANNER-FAIL", "", "scanner='X' error=RuntimeError: boom")
    doc = compact_report(ScanResult(findings=[failure]), min_severity=Severity.INFO)
    assert doc["complete"] is False
    assert doc["notes"][0].startswith("INCOMPLETE")


def test_extra_keys_are_added_at_the_top() -> None:
    doc = compact_report(_result(), extra={"fileCheck": {"path": "x"}})
    assert doc["fileCheck"] == {"path": "x"}
    assert doc["schemaVersion"] == COMPACT_SCHEMA_VERSION == "compact-v1"


def test_the_document_validates_against_its_schema() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    for doc in (compact_report(_result()), compact_report(ScanResult()),
                compact_report(_result(), extra={"fileCheck": {"path": "x"}})):
        jsonschema.Draft202012Validator(schema).validate(doc)


def test_scan_writes_it(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"remote": {"url": "http://example.com/mcp"}}}), encoding="utf-8",
    )
    result = CliRunner().invoke(cli, ["scan", str(tmp_path), "--format", "compact", "--fail-on", "none"])
    assert result.exit_code == 0, result.output
    doc = json.loads(result.output)
    assert doc["schemaVersion"] == "compact-v1"
    assert "AAK-TRANSPORT-001" in {f["ruleId"] for f in doc["findings"]}
