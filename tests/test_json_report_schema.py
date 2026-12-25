"""The JSON report is the json-v1 contract `schema/scan-report-v1.schema.json` describes.

Reports from an empty directory, from the vulnerable examples and from a result
holding every optional part (a scanner failure, an `--llm-scan` gap, a score,
related locations, a stale feed) validate against the schema. Every key the
writer emits is one the schema lists, so a new key is a deliberate schema edit;
the schema's required keys are exactly the ones always written; and
`--format json` and `--format json-v1` write the same bytes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit.commands import scan as scan_module
from agent_audit_kit.engine import _data_feeds, run_scan
from agent_audit_kit.models import Category, Notice, ScanResult, Severity, Suppression
from agent_audit_kit.output.json_report import REPORT_SCHEMA_VERSION, format_results
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners._helpers import make_finding
from agent_audit_kit.scoring import compute_score

jsonschema = pytest.importorskip("jsonschema")

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "schema" / "scan-report-v1.schema.json"
EXAMPLES = REPO_ROOT / "examples" / "vulnerable-configs"

#: The finding keys written before json-v1, in their order. A consumer written
#: against 0.6.39 reads these; they keep their names, order and meaning.
PRE_V1_FINDING_KEYS = (
    "ruleId", "title", "description", "severity", "category", "filePath", "lineNumber",
    "evidence", "remediation", "cveReferences", "owaspMcpReferences",
    "owaspAgenticReferences", "adversaReferences",
)
PRE_V1_SUMMARY_KEYS = (
    "critical", "high", "medium", "low", "info", "total", "reported", "minSeverity",
    "filesScanned", "rulesEvaluated", "scanDurationMs", "scannerFailures", "llmGaps", "complete",
)


def _schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _validate(doc: dict[str, Any]) -> None:
    jsonschema.Draft202012Validator(_schema()).validate(doc)


def _resolve(node: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in node:
        ref = node["$ref"]
        assert ref.startswith("#/$defs/"), ref
        node = schema["$defs"][ref[len("#/$defs/"):]]
    return node


def _unlisted_keys(value: Any, node: dict[str, Any], schema: dict[str, Any], where: str) -> list[str]:
    """Keys in `value` that the schema node for it does not name in `properties`."""
    node = _resolve(node, schema)
    missing: list[str] = []
    if isinstance(value, dict):
        props = node.get("properties")
        assert props is not None, f"{where}: an object the schema gives no properties"
        for key, child in value.items():
            if key not in props:
                missing.append(f"{where}.{key}")
                continue
            missing += _unlisted_keys(child, props[key], schema, f"{where}.{key}")
    elif isinstance(value, list) and "items" in node:
        for i, item in enumerate(value):
            missing += _unlisted_keys(item, node["items"], schema, f"{where}[{i}]")
    return missing


def _stale_feeds() -> dict[str, dict[str, str]]:
    feeds = _data_feeds()
    feeds["maliciousReleases"].update({"origin": "cached", "ageDays": "40.0", "stale": "true"})
    return feeds


def _everything_result() -> ScanResult:
    """A result holding every optional part of the report."""
    high = next(rid for rid, rule in RULES.items() if rule.severity is Severity.HIGH)
    finding = make_finding(high, "skills/a/SKILL.md", "evidence", 2)
    finding.related_locations = [
        {"file_path": "skills/b/SKILL.md", "line_number": 4, "message": "the other half"},
        {"file_path": "skills/c/SKILL.md", "line_number": None, "message": "whole file"},
    ]
    failure = make_finding("AAK-INTERNAL-SCANNER-FAIL", "", "scanner='Agent config' error=RuntimeError: boom")
    gap = make_finding("AAK-LLM-002", ".mcp.json", "tool 'x' not analyzed: no credential")
    result = ScanResult(
        findings=[finding, failure, gap],
        files_scanned=3,
        rules_evaluated=len(RULES),
        scan_duration_ms=12.5,
        data_feeds=_stale_feeds(),
        agent_surface_files=2,
        analysis={"typescript": {"status": "pattern-fallback", "grammar": "", "candidateFiles": "2", "analysedFiles": "0"}},
        advisory_hidden=2,
    )
    compute_score(result)
    return result


def _reports(tmp_path: Path) -> dict[str, dict[str, Any]]:
    examples = run_scan(EXAMPLES)
    compute_score(examples)
    return {
        "empty": json.loads(format_results(run_scan(tmp_path), project_root=tmp_path)),
        "examples": json.loads(format_results(examples, project_root=EXAMPLES)),
        "examples-info": json.loads(format_results(examples, Severity.INFO, project_root=EXAMPLES)),
        "everything": json.loads(format_results(_everything_result())),
    }


def test_the_schema_is_a_valid_draft_2020_12_schema() -> None:
    schema = _schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"].endswith("/schema/scan-report-v1.schema.json")
    assert schema["properties"]["schemaVersion"]["const"] == REPORT_SCHEMA_VERSION == "json-v1"


def test_reports_validate_and_list_only_keys_the_schema_names(tmp_path: Path) -> None:
    schema = _schema()
    for name, doc in _reports(tmp_path).items():
        _validate(doc)
        unlisted = _unlisted_keys(doc, schema, schema, name)
        assert not unlisted, f"keys the writer emits that the schema does not list: {unlisted}"


def test_the_everything_report_holds_every_optional_part() -> None:
    doc = json.loads(format_results(_everything_result()))
    assert set(doc) == {"schemaVersion", "tool", "version", "summary", "findings",
                        "dataFeeds", "analysis", "scannerFailures", "score", "grade", "scoreReliable"}
    assert doc["scoreReliable"] is False
    assert doc["summary"]["complete"] is False
    assert doc["scannerFailures"] == [{"scanner": "Agent config", "evidence": doc["scannerFailures"][0]["evidence"]}]
    assert "relatedLocations" in doc["findings"][0]
    assert doc["dataFeeds"]["maliciousReleases"]["stale"] == "true"
    assert doc["summary"]["advisoryHidden"] == 2


def test_schema_version_comes_first() -> None:
    doc = json.loads(format_results(ScanResult()))
    assert list(doc)[:4] == ["schemaVersion", "tool", "version", "summary"]
    assert doc["schemaVersion"] == "json-v1"


def test_required_keys_are_exactly_the_keys_always_written() -> None:
    schema = _schema()
    doc = json.loads(format_results(_everything_result()))
    finding = schema["$defs"]["finding"]
    always = [k for k in doc["findings"][0] if k != "relatedLocations"]
    assert sorted(finding["required"]) == sorted(always)
    assert "relatedLocations" in finding["properties"] and "relatedLocations" not in finding["required"]
    summary = schema["$defs"]["summary"]
    assert sorted(summary["required"]) == sorted(k for k in doc["summary"] if k != "advisoryHidden")
    assert "advisoryHidden" in summary["properties"] and "advisoryHidden" not in summary["required"]
    bare = json.loads(format_results(ScanResult()))
    assert sorted(schema["required"]) == sorted(bare)


def test_existing_consumers_keep_every_pre_v1_key_in_place() -> None:
    doc = json.loads(format_results(_everything_result()))
    keys = list(doc["findings"][0])
    assert tuple(keys[: len(PRE_V1_FINDING_KEYS)]) == PRE_V1_FINDING_KEYS
    assert keys[len(PRE_V1_FINDING_KEYS):] == [
        "helpUri", "fingerprint", "owaspAstReferences", "incidentReferences", "aicmReferences",
        "atlasReferences", "owaspLlmReferences", "cosaiMcpReferences", "nistAi6001References",
        "maestroReferences", "relatedLocations",
    ]
    assert set(PRE_V1_SUMMARY_KEYS) <= set(doc["summary"])
    assert {"tool", "version", "summary", "findings"} <= set(doc)


def test_schema_enums_are_the_model_enums() -> None:
    defs = _schema()["$defs"]
    assert defs["severity"]["enum"] == [s.value for s in Severity]
    assert defs["category"]["enum"] == [c.value for c in Category]


def test_help_uri_is_null_for_an_id_the_registry_does_not_hold() -> None:
    known = make_finding("AAK-TRANSPORT-001", ".mcp.json", "e", 1)
    unknown = make_finding("AAK-TRANSPORT-001", ".mcp.json", "e", 1)
    unknown.rule_id = "AAK-NOT-A-REGISTERED-RULE"
    doc = json.loads(format_results(ScanResult(findings=[known, unknown])))
    assert doc["findings"][0]["helpUri"] == "https://sattyamjjain.github.io/agent-audit-kit/docs/rules/AAK-TRANSPORT-001/"
    assert doc["findings"][1]["helpUri"] is None
    _validate(doc)


def test_a_finding_from_the_registry_carries_its_reference_lists() -> None:
    rule_id = next(rid for rid, r in RULES.items() if r.owasp_ast_references)
    finding = make_finding(rule_id, "SKILL.md", "e", 1)
    written = json.loads(format_results(ScanResult(findings=[finding]), Severity.INFO))["findings"][0]
    assert written["owaspAstReferences"] == RULES[rule_id].owasp_ast_references
    assert written["incidentReferences"] == finding.incident_references
    assert written["aicmReferences"] == finding.aicm_references
    rule = RULES[rule_id]
    assert written["atlasReferences"] == rule.atlas_references
    assert written["owaspLlmReferences"] == rule.owasp_llm_references
    assert written["cosaiMcpReferences"] == rule.cosai_mcp_references
    assert written["nistAi6001References"] == rule.nist_ai_600_1_references
    assert written["maestroReferences"] == rule.maestro_references
    assert rule.maestro_references, "every mapped rule sits in a MAESTRO layer"


def test_json_and_json_v1_write_the_same_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, split_runner: CliRunner,
) -> None:
    """One result, rendered through `aak scan` under both names; two real scans
    would differ in `scanDurationMs`."""
    result = _everything_result()
    monkeypatch.setattr(scan_module, "run_scan", lambda **_kwargs: result)
    outputs = {}
    for fmt in ("json", "json-v1"):
        invoked = split_runner.invoke(
            scan_module.scan_cmd,
            [str(tmp_path), "--format", fmt, "--fail-on", "none", "--allow-scanner-failure", "--no-step-summary"],
        )
        assert invoked.exit_code == 0, invoked.output
        outputs[fmt] = invoked.stdout
    assert outputs["json"] == outputs["json-v1"]
    _validate(json.loads(outputs["json-v1"]))


def test_aak_scan_writes_a_valid_json_v1_report(tmp_path: Path, split_runner: CliRunner) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"remote": {"url": "http://example.invalid/mcp"}}}), encoding="utf-8",
    )
    invoked = split_runner.invoke(
        scan_module.scan_cmd, [str(tmp_path), "--format", "json-v1", "--fail-on", "none", "--no-step-summary"],
    )
    assert invoked.exit_code == 0, invoked.output
    doc = json.loads(invoked.stdout)
    _validate(doc)
    assert doc["findings"], "the remote server without auth raised nothing"


RULE = "AAK-MCP-009"


def _busy() -> ScanResult:
    """A result with an expired waiver's open finding, one suppressed finding of
    each kind and two notices."""
    open_ = make_finding(RULE, ".mcp.json", "e", 3)
    open_.suppression = Suppression("waiver", "rejected", "old", ".agent-audit-kit.yml waivers[1]", owner="o", expires="2000-01-01")
    waived = make_finding(RULE, ".mcp.json", "e", 4)
    waived.suppression = Suppression("waiver", "accepted", "r", ".agent-audit-kit.yml waivers[0]", owner="o", expires="2099-12-31")
    commented = make_finding(RULE, "a.py", "e", 2)
    commented.suppression = Suppression("inline", "accepted", "fine", "a.py:1", path="a.py", line=1)
    info = make_finding("AAK-MCP-LINEAGE-STAINLESS-001", "package.json", "e", 1)
    info.suppression = Suppression("baseline", "accepted", "accepted in the baseline b.json", "b.json")
    return ScanResult(
        findings=[open_],
        suppressed=[waived, commented, info],
        notices=[Notice("waiver-expired", "expired"), Notice("inline-invalid", "bad", "a.py", 9)],
    )


def test_json_lists_suppressed_findings_and_notices_under_the_schema() -> None:
    doc = json.loads(format_results(_busy()))
    _validate(doc)
    assert not _unlisted_keys(doc, _schema(), _schema(), "busy")
    assert doc["summary"]["total"] == 1 and doc["summary"]["suppressed"] == 3
    assert doc["summary"]["suppressedBy"] == {"inline": 1, "waiver": 1, "baseline": 1}
    # The INFO baseline entry is below the default floor, so it is counted, not listed.
    assert [f["suppression"]["kind"] for f in doc["suppressedFindings"]] == ["waiver", "inline"]
    assert doc["findings"][0]["suppression"]["status"] == "rejected"
    assert doc["notices"][1] == {"kind": "inline-invalid", "level": "warning", "message": "bad", "path": "a.py", "line": 9}
