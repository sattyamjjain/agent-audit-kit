"""A framework report calls no control met that the scan read nothing for (`output/assessment.py`)."""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path

import pytest

from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import ScanResult
from agent_audit_kit.output import compliance, pdf_report
from agent_audit_kit.output.assessment import judged_rules, not_assessed
from agent_audit_kit.output.auditor_index import summary
from agent_audit_kit.output.frameworks import FRAMEWORK_KEYS, FRAMEWORKS
from _cli import split_runner


@pytest.mark.parametrize("key", FRAMEWORK_KEYS)
def test_an_empty_folder_meets_no_control(tmp_path: Path, key: str) -> None:
    text = compliance.format_results(_empty(tmp_path), key)
    assert "PASS" not in text.split("Controls met")[0].replace("a PASS means", "")
    total = len(FRAMEWORKS[key].controls)
    assert f"Controls met: 0/{total} (0%" in text
    assert f"{total} not assessed" in text


def _empty(root: Path) -> ScanResult:
    return run_scan(project_root=root, rules=None)


def test_only_controls_whose_rules_read_a_file_pass(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# hello\n", encoding="utf-8")
    result = run_scan(project_root=tmp_path)
    judged = judged_rules(result)
    unread = not_assessed(result, "soc2", judged)
    assert judged and 0 < len(unread) < len(FRAMEWORKS["soc2"].controls)
    text = compliance.format_results(result, "soc2")
    assert text.count("NOT ASSESSED") == len(unread)
    met = re.search(r"Controls met: (\d+)/(\d+)", text)
    assert met and int(met[1]) == int(met[2]) - len(unread)


def test_an_ignored_file_or_a_rule_outside_the_run_judges_nothing(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# hello\n", encoding="utf-8")
    assert judged_rules(run_scan(project_root=tmp_path, ignore_paths=["README.md"])) == frozenset()
    assert judged_rules(run_scan(project_root=tmp_path, rules=["AAK-MCP-001"])) <= {"AAK-MCP-001"}


def test_a_control_with_a_finding_fails_even_when_nothing_else_was_read() -> None:
    from agent_audit_kit.scanners._helpers import make_finding

    result = ScanResult(findings=[make_finding("AAK-MCP-001", ".mcp.json", "x", 1)],
                        rules_run=frozenset(), modules_read=frozenset())
    text = compliance.format_results(result, "soc2")
    assert "FAIL (1 finding(s)" in text and "PASS" not in text


def test_a_result_built_by_hand_that_read_files_keeps_its_answer() -> None:
    assert judged_rules(ScanResult(findings=[], files_scanned=1)) is None
    assert judged_rules(ScanResult(findings=[])) == frozenset()


def test_the_text_and_pdf_reports_list_the_controls_not_assessed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    result = _empty(tmp_path)
    text = pdf_report._text_report(result, "hipaa")
    listed = text.split("Controls not assessed")[1]
    assert all(f"- {name}" in listed for name in FRAMEWORKS["hipaa"].controls)
    pytest.importorskip("reportlab")
    from reportlab.platypus import paragraph as paragraphs

    seen: list[str] = []
    init = paragraphs.Paragraph.__init__

    def spy(self: object, body: str, *args: object, **kwargs: object) -> None:
        seen.append(body)
        init(self, body, *args, **kwargs)

    monkeypatch.setattr(paragraphs.Paragraph, "__init__", spy)
    pdf_report._build_pdf(result, "hipaa", str(tmp_path / "r.pdf"))
    assert "<b>Controls not assessed</b>" in seen
    assert "164.312(c) - Integrity" in seen


def test_the_evidence_bundle_claims_nothing_for_an_empty_folder(tmp_path: Path) -> None:
    project, out = tmp_path / "p", tmp_path / "bundle.zip"
    project.mkdir()
    run = split_runner().invoke(cli, ["evidence", "create", str(project), "-o", str(out), "--framework", "soc2"])
    assert run.exit_code == 0, run.stderr
    with zipfile.ZipFile(out) as archive:
        bundle = {name: archive.read(name).decode("utf-8") for name in archive.namelist()}
    assert "Controls met: 0/7 (0%)" in bundle["frameworks/soc2.txt"]
    index = bundle["auditor-index.md"]
    assert index.count("not assessed. None of them had a file to read") == 5
    artefacts = json.loads(bundle["manifest.json"])["auditorIndex"]["artefacts"]
    assert {record["assessed"] for record in artefacts.values()} == {False}
    (project / ".claude").mkdir()
    (project / ".claude" / "settings.json").write_text('{"permissions": {"deny": ["Bash(curl *)"]}}\n', encoding="utf-8")
    assert summary(run_scan(project_root=project), ())["artefacts"]["inventory"]["assessed"] is True
