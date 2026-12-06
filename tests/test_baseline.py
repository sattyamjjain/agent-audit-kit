"""`aak scan --create-baseline FILE` and `--baseline FILE`.

Adopting AAK on an existing repository takes one command: the baseline accepts
every open finding, and later scans gate only on new ones. A finding is matched
on its rule, path and fingerprint, not its line number, so code added above it
does not reopen it, while an edit to the flagged line does.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit.commands import scan as scan_module
from agent_audit_kit.commands.scan import scan_cmd
from agent_audit_kit.models import ScanResult
from agent_audit_kit.scanners._helpers import make_finding
from agent_audit_kit.suppression.baseline import BASELINE_SCHEMA_VERSION, load_baseline

REPO = Path(__file__).resolve().parent.parent
EXAMPLES = REPO / "examples" / "vulnerable-configs"
SCHEMA = REPO / "schema" / "baseline-v1.schema.json"
NO_AUTH = "01-no-auth-remote/.mcp.json"


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    shutil.copytree(EXAMPLES, root)
    return root


def _scan(runner: CliRunner, root: Path, *args: str) -> tuple[int, dict, str]:
    invoked = runner.invoke(scan_cmd, [str(root), "--format", "json", "--no-step-summary", *args])
    doc = json.loads(invoked.stdout) if invoked.stdout.strip().startswith("{") else {}
    return invoked.exit_code, doc, invoked.stderr


def _open(doc: dict) -> int:
    """Every open finding the scan made: those listed and the advisory-tier ones it hid,
    which a baseline also records (suppression runs before the tier, rules/tiers.py)."""
    return doc["summary"]["total"] + doc["summary"].get("advisoryHidden", 0)


def _create(runner: CliRunner, root: Path, *args: str) -> Path:
    baseline = root / ".aak-baseline.json"
    code, _doc, err = _scan(runner, root, "--create-baseline", str(baseline), "--fail-on", "low", *args)
    assert code == 0, err
    return baseline


def test_create_then_scan_suppresses_everything(project: Path, split_runner: CliRunner) -> None:
    code, before, _ = _scan(split_runner, project, "--fail-on", "none")
    assert before["summary"]["total"] > 0
    baseline = _create(split_runner, project)

    code, after, err = _scan(split_runner, project, "--baseline", str(baseline), "--fail-on", "low")
    assert code == 0, err
    assert after["findings"] == [] and after["summary"]["total"] == 0
    assert after["summary"]["suppressed"] == _open(before)
    assert after["summary"]["suppressedBy"] == {"inline": 0, "waiver": 0, "baseline": _open(before)}
    assert "notices" not in after


def test_create_baseline_reports_and_exits_0_whatever_fail_on_says(project: Path, split_runner: CliRunner) -> None:
    baseline = project / "b.json"
    code, doc, err = _scan(split_runner, project, "--create-baseline", str(baseline), "--fail-on", "low")
    assert code == 0
    assert doc["findings"], "the report is still written"
    written = sum(e["count"] for e in json.loads(baseline.read_text(encoding="utf-8"))["findings"])
    assert written == _open(doc) > doc["summary"]["total"]
    assert f"baseline: {written} findings written to {baseline}" in err


def test_lines_added_above_keep_findings_suppressed(project: Path, split_runner: CliRunner) -> None:
    baseline = _create(split_runner, project)
    target = project / NO_AUTH
    target.write_text("\n" * 10 + target.read_text(encoding="utf-8"), encoding="utf-8")
    code, doc, err = _scan(split_runner, project, "--baseline", str(baseline), "--fail-on", "low")
    assert code == 0, err
    assert doc["findings"] == []


def test_editing_a_flagged_line_reopens_its_findings_only(project: Path, split_runner: CliRunner) -> None:
    baseline = _create(split_runner, project)
    target = project / NO_AUTH
    text = target.read_text(encoding="utf-8")
    edited_line = next(i for i, line in enumerate(text.splitlines(), 1) if "192.168.1.50" in line)
    target.write_text(text.replace("192.168.1.50", "192.168.1.51"), encoding="utf-8")
    code, doc, _ = _scan(split_runner, project, "--baseline", str(baseline), "--fail-on", "none")
    reopened = {(f["filePath"], f["lineNumber"]) for f in doc["findings"]}
    assert reopened == {(NO_AUTH, edited_line)}


def test_a_new_finding_after_the_baseline_fails_the_gate(project: Path, split_runner: CliRunner) -> None:
    baseline = _create(split_runner, project)
    added = project / "99-added-later" / ".mcp.json"
    added.parent.mkdir()
    added.write_text(json.dumps({"mcpServers": {"new": {"url": "http://new.example.com/mcp"}}}), encoding="utf-8")
    code, doc, err = _scan(split_runner, project, "--baseline", str(baseline), "--fail-on", "high")
    assert code == 1
    assert {f["filePath"] for f in doc["findings"]} == {"99-added-later/.mcp.json"}
    assert "FAILED" in err and "99-added-later/.mcp.json" in err


def test_identical_lines_are_counted(tmp_path: Path, split_runner: CliRunner) -> None:
    """Two identical flagged lines in one file share a key; a baseline of one
    accepts one, and the second is new."""
    def write(names: list[str]) -> None:
        servers = ",\n".join(f'  "{n}": {{\n    "url": "http://10.0.0.5:3000/mcp"\n  }}' for n in names)
        (tmp_path / ".mcp.json").write_text('{"mcpServers": {\n' + servers + "\n}}\n", encoding="utf-8")

    write(["a"])
    baseline = tmp_path / "b.json"
    code, _, err = _scan(split_runner, tmp_path, "--rules", "AAK-MCP-009", "--create-baseline", str(baseline))
    assert code == 0, err
    write(["a", "b"])
    code, doc, _ = _scan(split_runner, tmp_path, "--rules", "AAK-MCP-009", "--baseline", str(baseline), "--fail-on", "none")
    assert len(doc["findings"]) == 1 and doc["summary"]["suppressed"] == 1


def test_recreating_an_unchanged_project_writes_the_same_bytes(project: Path, split_runner: CliRunner) -> None:
    first = _create(split_runner, project).read_bytes()
    assert _create(split_runner, project).read_bytes() == first


def test_the_file_is_baseline_v1_one_entry_per_line(project: Path, split_runner: CliRunner) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    baseline = _create(split_runner, project)
    doc = json.loads(baseline.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8"))).validate(doc)
    assert doc["schemaVersion"] == BASELINE_SCHEMA_VERSION
    entries = [line for line in baseline.read_text(encoding="utf-8").splitlines() if line.startswith('    {"ruleId"')]
    assert len(entries) == len(doc["findings"])
    keys = [(e["path"], e["ruleId"], e["fingerprint"]) for e in doc["findings"]]
    assert keys == sorted(keys)


def test_no_finding_lands_on_a_baseline_inside_the_scanned_tree(project: Path, split_runner: CliRunner) -> None:
    """If a future rule fires on baseline text (titles, 64-hex fingerprints), this
    fails rather than a user's build."""
    baseline = _create(split_runner, project)
    code, doc, _ = _scan(split_runner, project, "--no-suppressions", "--fail-on", "none", "--severity", "info")
    assert not [f for f in doc["findings"] if f["filePath"] == baseline.name]


def test_a_sarif_report_works_as_a_baseline(project: Path, split_runner: CliRunner) -> None:
    sarif = project.parent / "old.sarif"
    invoked = split_runner.invoke(scan_cmd, [str(project), "--format", "sarif", "-o", str(sarif), "--fail-on", "none", "--no-step-summary"])
    assert invoked.exit_code == 0
    code, doc, err = _scan(split_runner, project, "--baseline", str(sarif), "--fail-on", "low")
    assert code == 0, err
    assert doc["findings"] == [] and doc["summary"]["suppressedBy"]["baseline"] > 0


def test_a_sarif_without_fingerprints_is_refused(project: Path, split_runner: CliRunner) -> None:
    sarif = project.parent / "old.sarif"
    split_runner.invoke(scan_cmd, [
        str(project), "--format", "sarif", "-o", str(sarif), "--fail-on", "none",
        "--fingerprint-strategy", "disabled", "--no-step-summary",
    ])
    code, _, err = _scan(split_runner, project, "--baseline", str(sarif))
    assert code == 2
    assert "--fingerprint-strategy disabled" in err


@pytest.mark.parametrize(
    "content, said",
    [
        (None, "cannot be read"),
        ("not json", "is not valid JSON"),
        ('{"schemaVersion": "something-else"}', "neither a baseline-v1 file"),
        ('{"schemaVersion": "baseline-v1", "findings": [{"ruleId": "AAK-MCP-009", "path": "a", "fingerprint": "f", "count": 0}]}', "count must be"),
    ],
    ids=["missing", "not-json", "unknown-format", "bad-count"],
)
def test_an_unusable_baseline_exits_2(tmp_path: Path, split_runner: CliRunner, content: str | None, said: str) -> None:
    baseline = tmp_path / "b.json"
    if content is not None:
        baseline.write_text(content, encoding="utf-8")
    code, _, err = _scan(split_runner, tmp_path, "--baseline", str(baseline))
    assert code == 2
    assert said in err


@pytest.mark.parametrize("other", [["--diff", "HEAD"], ["--baseline", "x.json"]], ids=["diff", "baseline"])
def test_create_baseline_describes_the_whole_project(tmp_path: Path, split_runner: CliRunner, other: list[str]) -> None:
    code, _, err = _scan(split_runner, tmp_path, "--create-baseline", str(tmp_path / "b.json"), *other)
    assert code == 2
    assert "cannot be combined with --diff or --baseline" in err
    assert not (tmp_path / "b.json").exists()


def test_the_config_baseline_is_read_from_the_scanned_directory(project: Path, split_runner: CliRunner) -> None:
    _create(split_runner, project)
    (project / ".agent-audit-kit.yml").write_text("baseline: .aak-baseline.json\n", encoding="utf-8")
    code, doc, err = _scan(split_runner, project, "--fail-on", "low")
    assert code == 0, err
    assert doc["findings"] == []


def test_the_config_baseline_is_ignored_while_writing_a_new_one(project: Path, split_runner: CliRunner) -> None:
    baseline = _create(split_runner, project)
    (project / ".agent-audit-kit.yml").write_text("baseline: .aak-baseline.json\n", encoding="utf-8")
    again = project / "again.json"
    code, doc, _ = _scan(split_runner, project, "--create-baseline", str(again))
    assert code == 0 and doc["findings"]
    assert again.read_text(encoding="utf-8") == baseline.read_text(encoding="utf-8")


def test_stale_entries_are_noted_and_listed_with_verbose(project: Path, split_runner: CliRunner) -> None:
    baseline = _create(split_runner, project)
    shutil.rmtree(project / "01-no-auth-remote")
    code, doc, err = _scan(split_runner, project, "--baseline", str(baseline), "--fail-on", "none", "-v")
    stale = [n for n in doc["notices"] if n["kind"] == "baseline-stale"]
    assert len(stale) == 1 and "re-run --create-baseline" in stale[0]["message"]
    assert "baseline entry with nothing to match: AAK-MCP-001 01-no-auth-remote/.mcp.json" in err


def test_an_incomplete_run_still_exits_1_while_writing_a_baseline(
    tmp_path: Path, split_runner: CliRunner, monkeypatch: pytest.MonkeyPatch,
) -> None:
    failure = make_finding("AAK-INTERNAL-SCANNER-FAIL", "", "scanner='x' error=RuntimeError: boom")
    open_ = make_finding("AAK-MCP-009", ".mcp.json", "e", 1)
    monkeypatch.setattr(scan_module, "run_scan", lambda **_kw: ScanResult(findings=[failure, open_]))
    baseline = tmp_path / "b.json"
    code, _, err = _scan(split_runner, tmp_path, "--create-baseline", str(baseline))
    assert code == 1 and "INCOMPLETE" in err
    loaded = load_baseline(baseline)
    assert [key[0] for key in loaded.counts] == ["AAK-MCP-009"], "an incomplete-run finding is never written"
