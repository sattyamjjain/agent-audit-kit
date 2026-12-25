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
    assert [n["kind"] for n in after["notices"]] == ["baseline-no-reason"], "the one note: no entry has a reason yet"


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
        ('{"schemaVersion": "baseline-v1", "findings": [{"ruleId": "AAK-MCP-009", "path": "a", "fingerprint": "f", "reason": 5}]}', "reason must be"),
    ],
    ids=["missing", "not-json", "unknown-format", "bad-count", "bad-reason"],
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


# --- a reason on each entry (LFD126 brief, item 5) -------------------------------

REASON = "reviewed 2026-12-20: the remote is on the internal network only"
# The entry a reviewer gives a reason: a CRITICAL finding, so every report shows it
# at the default floor (AAK-MCP-001 on the same file is INFO from the config alone).
ACCEPTED = ("AAK-TRANSPORT-001", NO_AUTH)


def _give_reasons(baseline: Path, reason_for: dict[tuple[str, str], str]) -> None:
    """Add a `reason` to the entries keyed (ruleId, path), as a reviewer edits the file by hand."""
    doc = json.loads(baseline.read_text(encoding="utf-8"))
    for entry in doc["findings"]:
        if (entry["ruleId"], entry["path"]) in reason_for:
            entry["reason"] = reason_for[(entry["ruleId"], entry["path"])]
    baseline.write_text(json.dumps(doc, indent=2), encoding="utf-8")


def _suppressions(doc: dict) -> dict[tuple[str, str], set[str]]:
    seen: dict[tuple[str, str], set[str]] = {}
    for f in doc["suppressedFindings"]:
        seen.setdefault((f["ruleId"], f["filePath"]), set()).add(f["suppression"]["justification"])
    return seen


def test_an_entry_reason_is_the_suppression_justification(project: Path, split_runner: CliRunner) -> None:
    baseline = _create(split_runner, project)
    _give_reasons(baseline, {ACCEPTED: REASON})
    code, doc, err = _scan(split_runner, project, "--baseline", str(baseline), "--fail-on", "low")
    assert code == 0, err
    seen = _suppressions(doc)
    assert seen[ACCEPTED] == {REASON}
    others = set().union(*(v for k, v in seen.items() if k != ACCEPTED))
    assert others == {f"accepted in the baseline {baseline}"}, "an entry with no reason keeps the old text"


def test_an_entry_reason_reaches_sarif(project: Path, split_runner: CliRunner) -> None:
    baseline = _create(split_runner, project)
    _give_reasons(baseline, {ACCEPTED: REASON})
    out = project.parent / "r.sarif"
    invoked = split_runner.invoke(scan_cmd, [
        str(project), "--format", "sarif", "-o", str(out), "--baseline", str(baseline),
        "--fail-on", "none", "--no-step-summary",
    ])
    assert invoked.exit_code == 0, invoked.stderr
    results = json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]
    mine = [
        r["suppressions"][0]["justification"] for r in results
        if r["ruleId"] == ACCEPTED[0] and r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == NO_AUTH
    ]
    assert mine and set(mine) == {REASON}


def test_findings_accepted_without_a_reason_draw_one_note(project: Path, split_runner: CliRunner) -> None:
    baseline = _create(split_runner, project)
    _give_reasons(baseline, {ACCEPTED: REASON})
    code, doc, _ = _scan(split_runner, project, "--baseline", str(baseline), "--fail-on", "none")
    # The summary counts every finding the baseline accepted; `suppressedFindings`
    # leaves out the advisory-tier ones, as it does open ones.
    explained = sum(1 for f in doc["suppressedFindings"] if f["suppression"]["justification"] == REASON)
    no_reason = doc["summary"]["suppressedBy"]["baseline"] - explained
    assert explained >= 1 and no_reason >= 1
    notes = [n for n in doc["notices"] if n["kind"] == "baseline-no-reason"]
    assert len(notes) == 1 and notes[0]["level"] == "note"
    assert notes[0]["message"].startswith(f"{no_reason} findings the baseline {baseline} accepted have no reason")
    assert notes[0]["path"] == str(baseline)


def test_no_note_once_every_entry_has_a_reason(project: Path, split_runner: CliRunner) -> None:
    baseline = _create(split_runner, project)
    doc = json.loads(baseline.read_text(encoding="utf-8"))
    _give_reasons(baseline, {(e["ruleId"], e["path"]): REASON for e in doc["findings"]})
    code, after, err = _scan(split_runner, project, "--baseline", str(baseline), "--fail-on", "low")
    assert code == 0, err
    assert "notices" not in after


def test_a_blank_reason_counts_as_none(project: Path, split_runner: CliRunner) -> None:
    baseline = _create(split_runner, project)
    doc = json.loads(baseline.read_text(encoding="utf-8"))
    _give_reasons(baseline, {(e["ruleId"], e["path"]): "  " for e in doc["findings"]})
    _code, after, _ = _scan(split_runner, project, "--baseline", str(baseline), "--fail-on", "none")
    assert [n["kind"] for n in after["notices"]] == ["baseline-no-reason"]
    assert set().union(*_suppressions(after).values()) == {f"accepted in the baseline {baseline}"}


def test_recreating_keeps_the_reasons_of_entries_still_found(project: Path, split_runner: CliRunner) -> None:
    baseline = _create(split_runner, project)
    gone = next(e for e in json.loads(baseline.read_text(encoding="utf-8"))["findings"] if not e["path"].startswith("01-"))
    _give_reasons(baseline, {ACCEPTED: REASON, (gone["ruleId"], gone["path"]): "goes with its file"})
    shutil.rmtree(project / gone["path"].split("/")[0])
    code, _doc, err = _scan(split_runner, project, "--create-baseline", str(baseline), "--fail-on", "low")
    assert code == 0, err
    entries = json.loads(baseline.read_text(encoding="utf-8"))["findings"]
    reasons = {(e["ruleId"], e["path"]): e.get("reason") for e in entries}
    assert reasons[ACCEPTED] == REASON
    assert "goes with its file" not in baseline.read_text(encoding="utf-8")
    kept = sum(1 for e in entries if "reason" in e)
    assert f"{kept} reason{'s' if kept != 1 else ''} kept from the earlier file" in err
    again = _create(split_runner, project).read_bytes()
    assert again == baseline.read_bytes(), "re-creating with reasons still writes the same bytes"


def test_a_baseline_with_reasons_is_still_baseline_v1(project: Path, split_runner: CliRunner) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    baseline = _create(split_runner, project)
    _give_reasons(baseline, {ACCEPTED: REASON})
    _code, _doc, _ = _scan(split_runner, project, "--create-baseline", str(baseline), "--fail-on", "low")
    doc = json.loads(baseline.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(doc)
    assert schema["properties"]["findings"]["items"]["properties"]["reason"]["minLength"] == 1
    assert sum(1 for e in doc["findings"] if e.get("reason") == REASON) >= 1


def test_a_key_takes_the_first_reason_that_is_not_blank(tmp_path: Path) -> None:
    # Two entries may share a key (counts add up); a blank one first must not hide the other's reason.
    entry = {"ruleId": "AAK-MCP-009", "path": "a", "fingerprint": "f" * 64}
    baseline = tmp_path / "b.json"
    baseline.write_text(json.dumps({"schemaVersion": "baseline-v1", "findings": [
        {**entry, "reason": ""}, {**entry, "reason": " why "}, {**entry, "reason": "later"},
    ]}), encoding="utf-8")
    loaded = load_baseline(baseline)
    key = ("AAK-MCP-009", "a", "f" * 64)
    assert loaded.counts[key] == 3 and loaded.reasons[key] == "why"


def test_a_sarif_baseline_note_says_where_reasons_go(project: Path, split_runner: CliRunner) -> None:
    sarif = project.parent / "old.sarif"
    split_runner.invoke(scan_cmd, [str(project), "--format", "sarif", "-o", str(sarif), "--fail-on", "none", "--no-step-summary"])
    _code, doc, _ = _scan(split_runner, project, "--baseline", str(sarif), "--fail-on", "none")
    notes = [n["message"] for n in doc["notices"] if n["kind"] == "baseline-no-reason"]
    assert len(notes) == 1 and "a SARIF baseline has no place for one" in notes[0]
