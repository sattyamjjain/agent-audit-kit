"""`aak scan --format gitlab-sast`: the GitLab SAST report, schema 15.2.4 (output/gitlab_sast.py).

The schema is vendored unchanged under tests/fixtures/gitlab_sast/ (MIT, GitLab;
tests/fixtures/LICENSES.md), so the output is validated offline against the
version it names.
"""

from __future__ import annotations

import dataclasses
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import ScanResult, Severity, Suppression
from agent_audit_kit.output import gitlab_sast
from agent_audit_kit.scanners._helpers import make_finding

REPO = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO / "tests" / "fixtures" / "gitlab_sast" / "sast-report-format-15.2.4.json"
EXAMPLES = REPO / "examples" / "vulnerable-configs"
START = datetime(2026, 12, 7, 9, 30, 0, tzinfo=timezone.utc)
END = datetime(2026, 12, 7, 9, 30, 2, tzinfo=timezone.utc)

#: Fields GitLab's schema 15.0 removed; GitLab rejects a report carrying them.
REMOVED_IN_15 = {"category", "message", "cve", "scanner"}


@pytest.fixture(scope="module")
def schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def examples_report() -> dict[str, Any]:
    result = run_scan(EXAMPLES)
    return gitlab_sast.sast_report(result, project_root=EXAMPLES, start=START, end=END)


def _validate(doc: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    jsonschema = pytest.importorskip("jsonschema")
    validator = jsonschema.Draft7Validator(schema)
    return [f"{list(e.absolute_path)}: {e.message}" for e in validator.iter_errors(doc)]


def test_the_vendored_schema_is_the_version_the_report_names(schema: dict[str, Any]) -> None:
    assert schema["self"]["version"] == gitlab_sast.SCHEMA_VERSION == "15.2.4"
    assert gitlab_sast.SCHEMA_URL.endswith(f"v{gitlab_sast.SCHEMA_VERSION}/dist/sast-report-format.json")


def test_the_examples_report_validates(examples_report: dict[str, Any], schema: dict[str, Any]) -> None:
    assert examples_report["vulnerabilities"], "the examples should raise findings"
    assert _validate(examples_report, schema) == []
    assert examples_report["version"] == "15.2.4"
    scan = examples_report["scan"]
    assert (scan["type"], scan["status"]) == ("sast", "success")
    assert (scan["start_time"], scan["end_time"]) == ("2026-12-07T09:30:00", "2026-12-07T09:30:02")
    assert scan["analyzer"]["id"] == scan["scanner"]["id"] == "agent-audit-kit"


def test_no_field_the_schema_does_not_list_is_written(examples_report: dict[str, Any], schema: dict[str, Any]) -> None:
    """The schema allows extra keys, so validation alone would not catch a field
    15.0 removed; every key written must be one the schema names."""
    props = schema["properties"]
    assert set(examples_report) <= set(props)
    assert set(examples_report["scan"]) <= set(props["scan"]["properties"])
    vuln_props = set(props["vulnerabilities"]["items"]["properties"])
    for vuln in examples_report["vulnerabilities"]:
        assert set(vuln) <= vuln_props, set(vuln) - vuln_props
        assert not set(vuln) & REMOVED_IN_15
        assert set(vuln["location"]) <= {"file", "start_line"}


def test_ids_are_uuids_unique_and_stable_across_runs(examples_report: dict[str, Any]) -> None:
    ids = [v["id"] for v in examples_report["vulnerabilities"]]
    assert len(ids) == len(set(ids))
    assert all(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", i) for i in ids)
    again = gitlab_sast.sast_report(run_scan(EXAMPLES), project_root=EXAMPLES, start=START, end=END)
    assert [v["id"] for v in again["vulnerabilities"]] == ids


def _cleartext_project(root: Path, blank_lines: int) -> Path:
    root.mkdir()
    body = "\n" * blank_lines + json.dumps(
        {"mcpServers": {"remote": {"url": "http://mcp.example.invalid/sse"}}}, indent=2,
    )
    (root / ".mcp.json").write_text(body, encoding="utf-8")
    return root


def test_an_id_follows_its_line_when_code_above_it_moves(tmp_path: Path) -> None:
    def ids(root: Path) -> list[tuple[str, int]]:
        doc = gitlab_sast.sast_report(run_scan(root), project_root=root, start=START, end=END)
        return [(v["id"], v["location"]["start_line"])
                for v in doc["vulnerabilities"] if v["identifiers"][0]["value"] == "AAK-TRANSPORT-001"]

    before = ids(_cleartext_project(tmp_path / "a", 0))
    after = ids(_cleartext_project(tmp_path / "b", 3))
    assert before
    assert [i for i, _ in after] == [i for i, _ in before]
    assert [line for _, line in after] == [line + 3 for _, line in before]


def test_the_same_line_in_two_files_gets_two_ids(tmp_path: Path) -> None:
    line = "same line"
    findings = [make_finding("AAK-TRANSPORT-001", "a/.mcp.json", line, 1), make_finding("AAK-TRANSPORT-001", "b/.mcp.json", line, 1)]
    doc = gitlab_sast.sast_report(ScanResult(findings=findings), project_root=tmp_path, start=START, end=END)
    assert len({v["id"] for v in doc["vulnerabilities"]}) == 2
    twice = [make_finding("AAK-TRANSPORT-001", "a/.mcp.json", "x", 1)] * 2
    doc = gitlab_sast.sast_report(ScanResult(findings=twice), project_root=tmp_path, start=START, end=END)
    assert len({v["id"] for v in doc["vulnerabilities"]}) == 2


def test_severity_map() -> None:
    assert gitlab_sast.SEVERITY_NAMES == {
        Severity.CRITICAL: "Critical", Severity.HIGH: "High", Severity.MEDIUM: "Medium",
        Severity.LOW: "Low", Severity.INFO: "Info",
    }


def test_the_rule_is_the_primary_identifier_and_cves_link_nvd(schema: dict[str, Any]) -> None:
    from agent_audit_kit.rules.builtin import RULES

    rule_id = next(r for r, rule in RULES.items() if rule.cve_references and rule.cve_references[0].startswith("CVE-"))
    finding = make_finding(rule_id, "package.json", "pinned below the fix", 3)
    doc = gitlab_sast.sast_report(ScanResult(findings=[finding]), start=START, end=END)
    assert _validate(doc, schema) == []
    [vuln] = doc["vulnerabilities"]
    primary, *rest = vuln["identifiers"]
    assert (primary["type"], primary["value"]) == ("agent_audit_kit_rule", rule_id)
    assert primary["url"] == vuln["links"][0]["url"] == f"https://sattyamjjain.github.io/agent-audit-kit/docs/rules/{rule_id}/"
    assert rest and all(i["type"] == "cve" and i["url"].startswith("https://nvd.nist.gov/vuln/detail/CVE-") for i in rest)
    assert vuln["location"] == {"file": "package.json", "start_line": 3}
    assert vuln["severity"] == gitlab_sast.SEVERITY_NAMES[finding.severity]
    assert "pinned below the fix" in vuln["description"]


def test_run_records_are_not_vulnerabilities_and_mark_the_scan_failed(schema: dict[str, Any]) -> None:
    findings = [
        make_finding("AAK-TRANSPORT-001", ".mcp.json", "x", 2),
        make_finding("AAK-INTERNAL-SCANNER-FAIL", "<scanner>", "scanner='mcp_config' error=RuntimeError: boom"),
        make_finding("AAK-INTERNAL-SCANNER-FAIL", "huge.json", "scanner='mcp_config' error=refused: too large"),
    ]
    doc = gitlab_sast.sast_report(ScanResult(findings=findings), start=START, end=END)
    assert _validate(doc, schema) == []
    assert [v["identifiers"][0]["value"] for v in doc["vulnerabilities"]] == ["AAK-TRANSPORT-001"]
    assert doc["scan"]["status"] == "failure"
    warned = [m["value"] for m in doc["scan"]["messages"] if m["level"] == "warn"]
    assert any("boom" in m for m in warned) and any("huge.json" in m for m in warned)


def test_suppressed_findings_are_left_out() -> None:
    finding = make_finding("AAK-TRANSPORT-001", ".mcp.json", "x", 2)
    finding.suppression = Suppression("inline", "accepted", "lab server", ".mcp.json:1", path=".mcp.json", line=1)
    doc = gitlab_sast.sast_report(ScanResult(suppressed=[finding]), start=START, end=END)
    assert doc["vulnerabilities"] == []
    assert any("suppressed" in m["value"] for m in doc["scan"]["messages"])


def test_a_finding_without_a_line_has_no_start_line(schema: dict[str, Any]) -> None:
    doc = gitlab_sast.sast_report(
        ScanResult(findings=[make_finding("AAK-TRANSPORT-001", ".mcp.json", "x")]), start=START, end=END,
    )
    assert doc["vulnerabilities"][0]["location"] == {"file": ".mcp.json"}
    assert _validate(doc, schema) == []


def test_capped_strings_stay_within_the_schema(schema: dict[str, Any]) -> None:
    # An id no rule has, so the name is the finding's own long title, not a rule's.
    finding = dataclasses.replace(
        make_finding("AAK-TRANSPORT-001", ".mcp.json", "x", 1), rule_id="AAK-NO-SUCH-RULE", title="t" * 400,
    )
    finding.remediation = "r" * 9000
    doc = gitlab_sast.sast_report(ScanResult(findings=[finding]), start=START, end=END)
    [vuln] = doc["vulnerabilities"]
    assert len(vuln["name"]) == 255 and len(vuln["solution"]) == 7000
    assert _validate(doc, schema) == []


def test_format_results_is_the_report_as_json() -> None:
    result = ScanResult(findings=[make_finding("AAK-TRANSPORT-001", ".mcp.json", "x", 2)])
    text = gitlab_sast.format_results(result, start=START, end=END)
    assert json.loads(text) == gitlab_sast.sast_report(result, start=START, end=END)


def test_hidden_advisory_findings_are_a_scan_message(schema: dict[str, Any]) -> None:
    result = ScanResult(findings=[make_finding("AAK-TRANSPORT-001", ".mcp.json", "x", 2)])
    doc = gitlab_sast.sast_report(result, start=START, end=END)
    assert not any("advisory" in m["value"] for m in doc["scan"].get("messages", []))
    result.advisory_hidden = 2
    doc = gitlab_sast.sast_report(result, start=START, end=END)
    assert {"level": "info", "value": "2 advisory findings hidden (posture checks that fire on nearly every "
            "config): --include-advisory shows them"} in doc["scan"]["messages"]
    assert _validate(doc, schema) == []


def test_a_custom_rule_finding_is_a_vulnerability_with_its_rules_title_and_page(
    tmp_path: Path, schema: dict[str, Any],
) -> None:
    from _custom_findings import CUSTOM_PAGE, CUSTOM_TITLES, CUSTOM_WITH_PAGE, CUSTOM_WITHOUT_PAGE, custom_scan

    with custom_scan(tmp_path) as (root, result):
        doc = gitlab_sast.sast_report(result, project_root=root, start=START, end=END)
    assert _validate(doc, schema) == []
    by_rule = {v["identifiers"][0]["value"]: v for v in doc["vulnerabilities"]}
    assert set(by_rule) == {CUSTOM_WITH_PAGE, CUSTOM_WITHOUT_PAGE}
    with_page, without = by_rule[CUSTOM_WITH_PAGE], by_rule[CUSTOM_WITHOUT_PAGE]
    assert with_page["name"] == CUSTOM_TITLES[CUSTOM_WITH_PAGE]
    assert with_page["identifiers"][0]["url"] == CUSTOM_PAGE and with_page["links"] == [{"url": CUSTOM_PAGE}]
    assert without["name"] == CUSTOM_TITLES[CUSTOM_WITHOUT_PAGE]
    assert "url" not in without["identifiers"][0] and "links" not in without
