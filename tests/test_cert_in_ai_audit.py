"""The `cert-in-ai-audit-2026` framework: CERT-In's AI Security Auditing Guidelines v1.0 (CISG-2026-04).

CERT-In's guidelines carry no licence and its site allows reproduction only with
permission, so the framework cites section numbers and names each control in
AAK's own short words. The mapping is AAK's reading, reviewed by neither CERT-In
nor an auditor, so it is labelled derived; and the guidelines' s.7.5 says design
documents alone cannot show a control is effective, so every row is labelled
design evidence. Clauses only run-time records, testing or judgement can settle
are listed apart, never printed as PASS and never counted in "Controls with no finding".
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.models import ScanResult
from agent_audit_kit.output import auditor_index
from agent_audit_kit.output import frameworks as fw
from agent_audit_kit.output.compliance import format_results
from agent_audit_kit.output.pdf_report import _text_report
from agent_audit_kit.scanners._helpers import make_finding

KEY = "cert-in-ai-audit-2026"
FRAMEWORK = fw.FRAMEWORKS[KEY]
_SECTION = re.compile(r"^s\.\d+(\.\d+)* ")


def test_it_is_a_counted_standard_with_its_source() -> None:
    assert FRAMEWORK.kind == "standard"
    assert KEY in fw.FRAMEWORK_KEYS and KEY in fw.COMPLIANCE_CHOICES and KEY in fw.REPORT_CHOICES
    assert FRAMEWORK.source["url"] == "https://www.cert-in.org.in/PDF/AI_Security_Auditing_Guidelines.pdf"
    assert FRAMEWORK.source["doc_id"].startswith("CISG-2026-04")
    assert FRAMEWORK.source["published"] == "Version 1.0, 04 November 2026"


def test_it_is_labelled_derived_and_design_evidence() -> None:
    assert "derived mapping" in FRAMEWORK.title and "not effectiveness" in FRAMEWORK.title
    mapping = FRAMEWORK.source["mapping"]
    assert mapping.startswith("Derived:") and "s.7.5" in mapping and "own short words" in mapping


def test_every_row_cites_a_section_number_never_a_table() -> None:
    """The document repeats and skips table numbers, so only section numbers are cited."""
    for name in list(FRAMEWORK.controls) + [clause for clause, _ in FRAMEWORK.not_evidenced]:
        assert _SECTION.match(name), name
        assert "Table" not in name, name


def test_the_s97_rows_map_the_auditor_index_rule_lists() -> None:
    """The bundle's auditor index and this framework read one list per record, so they cannot disagree."""
    rows = {name: spec for name, spec in FRAMEWORK.controls.items() if name.startswith("s.9.7 ")}
    by_list = {spec.rule_ids: name for name, spec in rows.items()}
    for rules in (auditor_index.INVENTORY_RULES, auditor_index.LEAST_PRIVILEGE_RULES,
                  auditor_index.APPROVAL_GATE_RULES, auditor_index.TOOL_CALL_LOG_RULES,
                  auditor_index.CHANGE_CONTROL_RULES):
        assert rules in by_list, rules
        assert not rows[by_list[rules]].categories and not rows[by_list[rules]].asi


def test_clauses_no_file_can_evidence_are_printed_apart_and_never_pass() -> None:
    result = ScanResult(files_scanned=1)
    console = format_results(result, KEY)
    block = console.split("  Not evidenced by a scan of files", 1)[1].split("Controls with no finding:", 1)[0]
    for clause, where in FRAMEWORK.not_evidenced:
        assert f"    {clause}: {where}" in block
    assert "PASS" not in block and "FAIL" not in block
    total = len(FRAMEWORK.controls)
    assert f"Controls with no finding: {total}/{total} (100%)" in console  # the not-evidenced clauses are not counted
    text = _text_report(result, KEY)
    assert all(f"- {clause}: {where}" in text for clause, where in FRAMEWORK.not_evidenced)
    clauses = [clause for clause, _ in FRAMEWORK.not_evidenced]
    for needed in ("s.5 Risk tier", "s.7.5 Operating effectiveness of each control",
                   "s.9.7 Approval given for a consequential action",
                   "s.9.7 Execution chain logged and protected from change"):
        assert needed in clauses


def test_the_source_block_prints_the_mapping_label() -> None:
    assert "    Mapping:     Derived:" in format_results(ScanResult(), KEY)


def test_a_framework_prints_the_block_only_when_it_lists_such_clauses() -> None:
    for key, framework in fw.FRAMEWORKS.items():
        printed = "Not evidenced by a scan of files" in format_results(ScanResult(), key)
        assert printed == bool(framework.not_evidenced), key


def test_findings_land_on_the_clause_that_reads_them() -> None:
    approval = make_finding("AAK-PERM-AUTOAPPROVE-001", ".claude/settings.json", "Bash", 1)
    secret = make_finding("AAK-SECRET-007", ".mcp.json", "API_KEY", 1)
    pii = make_finding("AAK-INDIA-PII-001", "users.csv", "1234", 1)
    licence = make_finding("AAK-LEGAL-002", "package.json", "{}", 1)
    grouped = fw.group_findings([approval, secret, pii, licence], KEY)
    hits = {name: [f.rule_id for f in found] for name, found in grouped.items() if found}
    assert hits["s.9.7 Human approval gates for consequential actions (as configured)"] == [
        "AAK-PERM-AUTOAPPROVE-001"]
    secrets_row = next(name for name in hits if name.startswith("s.10.3 Secrets management"))
    assert hits[secrets_row] == ["AAK-SECRET-007"]
    # Personal data and licences are not s.10.3's secrets or s.8.6's components: Unmapped, not guessed.
    assert hits[fw.UNMAPPED] == ["AAK-INDIA-PII-001", "AAK-LEGAL-002"]


def test_scan_and_report_take_the_key(tmp_path: Path) -> None:
    res = CliRunner().invoke(cli, ["scan", str(tmp_path), "--compliance", KEY])
    assert res.exit_code in (0, 1), res.output
    assert "Not evidenced by a scan of files" in res.output and "CISG-2026-04" in res.output


def test_the_pdf_lists_the_clauses_apart() -> None:
    import io

    pytest.importorskip("reportlab")
    from agent_audit_kit.output.pdf_report import _build_pdf

    buffer = io.BytesIO()
    assert _build_pdf(ScanResult(), KEY, buffer) is True
    assert buffer.getvalue().startswith(b"%PDF")
