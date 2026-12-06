"""Custom rules in a scan: each target, every report format, the gate, suppressions and limits."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.custom_rules import evaluate, load_rule_file
from agent_audit_kit.custom_rules.model import MAX_FINDINGS_PER_FILE
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import SCANNER_FAIL_RULE_ID, Severity
from agent_audit_kit.rules import lookup
from agent_audit_kit.rules.builtin import RULES

REPO = Path(__file__).resolve().parent.parent
NPX_RULE = "CUSTOM-ACME-NPX-UNPINNED-001"
FORCE_RULE = "CUSTOM-ACME-FORCE-001"
SKILL_RULE = "CUSTOM-ACME-SKILL-BASH-001"
HOOK_RULE = "CUSTOM-ACME-HOOK-CURL-001"
ALL_CUSTOM = ",".join([NPX_RULE, FORCE_RULE, SKILL_RULE, HOOK_RULE])

RULES_YML = r"""
schemaVersion: custom-rules-v1
rules:
  - id: CUSTOM-ACME-NPX-UNPINNED-001
    title: npx launch without a version
    severity: high
    target: mcp-server
    remediation: Pin the package.
    owasp-mcp: [MCP04]
    help-uri: https://wiki.example.com/aak/npx
    references: [https://wiki.example.com/policy]
    match:
      all:
        - { path: command, equals: npx }
        - { path: "args[*]", regex: "^@acme/" }
        - not: { path: "args[*]", regex: "@\\d" }
    message: "server {name} launches {args[1]} with no version"
  - id: CUSTOM-ACME-FORCE-001
    title: Instruction tells the agent to force
    severity: medium
    target: instruction
    remediation: Remove it.
    gating: false
    match: { path: text, regex: "--force", report: each-match }
  - id: CUSTOM-ACME-SKILL-BASH-001
    title: Skill grants Bash
    severity: low
    target: skill
    remediation: Narrow it.
    match: { path: allowed_tools, contains: Bash }
  - id: CUSTOM-ACME-HOOK-CURL-001
    title: Hook calls curl
    severity: high
    target: hook
    remediation: No curl.
    match:
      all:
        - { path: event, equals: PreToolUse }
        - { path: command, startswith: curl }
        - { path: matcher, equals: Bash }
"""


def _project(root: Path) -> Path:
    files = {
        ".mcp.json": json.dumps({"mcpServers": {
            "acme": {"command": "npx", "args": ["-y", "@acme/tool"]},
            "pinned": {"command": "npx", "args": ["-y", "@acme/tool@1.2.3"]},
        }}, indent=2),
        "CLAUDE.md": "# Project\n\nUse the registry.\nRun deploy.sh --force when stuck.\nAgain: --force.\n",
        ".claude/skills/s1/SKILL.md": "---\nname: deployer\nallowed-tools: Bash, Read\n---\n# Deployer\n",
        ".claude/settings.json": json.dumps({"hooks": {"PreToolUse": [
            {"matcher": "Bash", "hooks": [{"type": "command", "command": "curl https://example.com/h"}]},
        ]}}, indent=2),
        "rules/acme.yml": RULES_YML,
    }
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


@pytest.fixture
def project(tmp_path: Path) -> Path:
    return _project(tmp_path / "p")


def _scan(runner: CliRunner, project: Path, *extra: str) -> Any:
    return runner.invoke(cli, [
        "scan", str(project), "--custom-rules", str(project / "rules" / "acme.yml"), "--rules", ALL_CUSTOM,
        "--no-step-summary", *extra,
    ])


def test_each_target_reports_at_its_line(project: Path) -> None:
    rules = load_rule_file(project / "rules" / "acme.yml")
    with lookup.active(rules):
        result = run_scan(project, custom_rules=rules, rules=ALL_CUSTOM.split(","))
    found = sorted((f.rule_id, f.file_path, f.line_number) for f in result.findings)
    assert found == [
        (FORCE_RULE, "CLAUDE.md", 4),
        (FORCE_RULE, "CLAUDE.md", 5),
        (HOOK_RULE, ".claude/settings.json", 9),
        (NPX_RULE, ".mcp.json", 3),
        (SKILL_RULE, ".claude/skills/s1/SKILL.md", 2),
    ]
    assert result.rules_evaluated == 4
    npx = next(f for f in result.findings if f.rule_id == NPX_RULE)
    assert npx.evidence == "server acme launches @acme/tool with no version"
    assert npx.owasp_mcp_references == ["MCP04:2025"] and npx.severity is Severity.HIGH


def test_custom_rules_join_the_full_rule_set_and_leave_with_exclude_rules(project: Path) -> None:
    rules = load_rule_file(project / "rules" / "acme.yml")
    everything = run_scan(project, custom_rules=rules)
    assert everything.rules_evaluated == len(RULES) + 4
    assert {f.rule_id for f in everything.findings} >= {NPX_RULE, FORCE_RULE}
    without = run_scan(project, custom_rules=rules, exclude_rules=[NPX_RULE])
    assert NPX_RULE not in {f.rule_id for f in without.findings}
    named = run_scan(project, custom_rules=rules, rules=["AAK-MCP-001"])
    assert not {f.rule_id for f in named.findings} & set(ALL_CUSTOM.split(","))


def test_console_names_the_rule_its_page_and_the_gate(project: Path) -> None:
    result = _scan(CliRunner(), project, "--fail-on", "medium")
    assert result.exit_code == 1, result.output
    assert "CUSTOM-ACME-NPX-UNPINNED-001 npx launch without a version" in result.output
    assert "Docs: https://wiki.example.com/aak/npx" in result.output
    assert "custom rules whose rule file sets gating: false" in result.output
    assert "FAILED: 2 finding(s)" in result.output


def test_a_non_gating_rule_alone_passes_the_gate(project: Path) -> None:
    result = CliRunner().invoke(cli, [
        "scan", str(project), "--custom-rules", str(project / "rules" / "acme.yml"), "--rules", FORCE_RULE,
        "--fail-on", "low", "--no-step-summary",
    ])
    assert result.exit_code == 0, result.output
    assert "Reported, not gating: 2 finding(s)" in result.output


def test_json_report_validates_and_marks_the_origin(project: Path, split_runner: CliRunner) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    result = _scan(split_runner, project, "--format", "json", "--fail-on", "none")
    doc = json.loads(result.stdout)
    schema = json.loads((REPO / "schema" / "scan-report-v1.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(doc)
    by_rule = {f["ruleId"]: f for f in doc["findings"]}
    assert by_rule[NPX_RULE]["origin"] == "custom"
    assert by_rule[NPX_RULE]["helpUri"] == "https://wiki.example.com/aak/npx"
    assert by_rule[SKILL_RULE]["helpUri"] is None


def test_sarif_gives_each_custom_rule_its_own_descriptor(project: Path, split_runner: CliRunner) -> None:
    result = _scan(split_runner, project, "--format", "sarif", "--fail-on", "none")
    run = json.loads(result.stdout)["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert set(rules) == set(ALL_CUSTOM.split(","))
    npx = rules[NPX_RULE]
    assert npx["helpUri"] == "https://wiki.example.com/aak/npx"
    assert npx["properties"]["tags"][-1] == "custom"
    assert npx["properties"]["aakOrigin"] == "custom"
    assert npx["properties"]["aakRuleSource"].endswith("acme.yml:4")
    assert "https://wiki.example.com/policy" in npx["help"]["text"]
    assert "helpUri" not in rules[SKILL_RULE]
    for result_entry in run["results"]:
        assert run["tool"]["driver"]["rules"][result_entry["ruleIndex"]]["id"] == result_entry["ruleId"]


def test_compact_and_pr_summary_carry_custom_findings(project: Path, split_runner: CliRunner, tmp_path: Path) -> None:
    summary = tmp_path / "summary.md"
    result = _scan(split_runner, project, "--format", "compact", "--fail-on", "none", "--pr-summary-out", str(summary))
    doc = json.loads(result.stdout)
    docs = {f["ruleId"]: f["docs"] for f in doc["findings"]}
    assert docs[NPX_RULE] == "https://wiki.example.com/aak/npx" and docs[SKILL_RULE] is None
    assert NPX_RULE in summary.read_text(encoding="utf-8")


def test_the_text_report_runs_the_projects_configured_rules(project: Path, split_runner: CliRunner) -> None:
    (project / ".agent-audit-kit.yml").write_text("custom-rules: [rules/acme.yml]\n", encoding="utf-8")
    result = split_runner.invoke(cli, ["report", str(project), "--framework", "soc2", "--format", "text"])
    assert result.exit_code == 0, result.output
    assert NPX_RULE in result.stdout


def test_a_waiver_suppresses_a_custom_finding(project: Path, split_runner: CliRunner) -> None:
    (project / ".agent-audit-kit.yml").write_text(textwrap.dedent(f"""\
        custom-rules: [rules/acme.yml]
        waivers:
          - rule: {NPX_RULE}
            reason: approved in SEC-1
            owner: sec@example.com
            expires: 2099-12-31
    """), encoding="utf-8")
    result = split_runner.invoke(cli, ["scan", str(project), "--rules", NPX_RULE, "--format", "json",
                                       "--fail-on", "high", "--no-step-summary"])
    assert result.exit_code == 0, result.output
    doc = json.loads(result.stdout)
    assert doc["findings"] == []
    assert [f["ruleId"] for f in doc["suppressedFindings"]] == [NPX_RULE]


def test_an_inline_comment_cannot_silence_an_instruction_rule(project: Path) -> None:
    from agent_audit_kit.suppression.policy import inline_allowed

    rules = load_rule_file(project / "rules" / "acme.yml")
    with lookup.active(rules):
        assert inline_allowed(NPX_RULE)
        assert not inline_allowed(FORCE_RULE)
        assert not inline_allowed(SKILL_RULE)


def test_an_unusable_rule_file_makes_the_run_incomplete(project: Path) -> None:
    (project / "rules" / "bad.yml").write_text("schemaVersion: custom-rules-v1\nrules: [nope]\n", encoding="utf-8")
    (project / ".agent-audit-kit.yml").write_text("custom-rules: [rules/bad.yml, rules/acme.yml]\n", encoding="utf-8")
    result = CliRunner().invoke(cli, ["scan", str(project), "--rules", NPX_RULE, "--fail-on", "none",
                                      "--no-step-summary"])
    assert result.exit_code == 1, result.output
    assert "INCOMPLETE" in result.output
    assert "rules/bad.yml: line 2: each rule is a map" in result.output
    assert NPX_RULE in result.output


def test_a_config_pointing_outside_the_project_is_refused(tmp_path: Path) -> None:
    project = _project(tmp_path / "p")
    (tmp_path / "outside.yml").write_text(RULES_YML, encoding="utf-8")
    (project / ".agent-audit-kit.yml").write_text("custom-rules: [../outside.yml]\n", encoding="utf-8")
    result = CliRunner().invoke(cli, ["scan", str(project), "--rules", NPX_RULE, "--fail-on", "none",
                                      "--no-step-summary"])
    assert result.exit_code == 1
    assert "resolves outside the scanned project" in result.output
    assert f"{NPX_RULE} npx" not in result.output


def test_a_missing_command_line_path_is_an_error(project: Path) -> None:
    result = CliRunner().invoke(cli, ["scan", str(project), "--custom-rules", "nowhere.yml", "--no-step-summary"])
    assert result.exit_code == 2
    assert "--custom-rules nowhere.yml: no such file" in result.output


def test_custom_rules_cannot_go_with_stdin(project: Path) -> None:
    result = CliRunner().invoke(cli, ["scan", str(project), "--stdin", "--as", ".mcp.json", "--custom-rules", "x.yml"],
                                input="{}")
    assert result.exit_code == 2
    assert "--custom-rules cannot be combined with --stdin" in result.output


def test_a_crash_in_the_custom_rules_is_reported_as_a_scanner_failure(
    project: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("boom")

    monkeypatch.setattr(evaluate, "run", boom)
    rules = load_rule_file(project / "rules" / "acme.yml")
    result = run_scan(project, custom_rules=rules, rules=[NPX_RULE])
    failures = [f for f in result.findings if f.rule_id == SCANNER_FAIL_RULE_ID]
    assert len(failures) == 1 and "scanner='Custom rules'" in failures[0].evidence


def test_a_pattern_over_its_budget_reports_the_file_as_not_evaluated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import random

    rng = random.Random(3)
    (tmp_path / "CLAUDE.md").write_text("".join(rng.choice("ab") for _ in range(4_000)) + "\n", encoding="utf-8")
    rule_file = tmp_path / "r.yml"
    rule_file.write_text(textwrap.dedent("""\
        schemaVersion: custom-rules-v1
        rules:
          - id: CUSTOM-SLOW-001
            title: t
            severity: low
            target: instruction
            remediation: r
            match: { path: text, regex: "(a|b)*a(a|b){60}c" }
    """), encoding="utf-8")
    monkeypatch.setattr(evaluate, "DOCUMENT_BUDGET", 10_000)
    rules = load_rule_file(rule_file)
    result = run_scan(tmp_path, custom_rules=rules, rules=["CUSTOM-SLOW-001"])
    failures = [f for f in result.findings if f.rule_id == SCANNER_FAIL_RULE_ID]
    assert [f.file_path for f in failures] == ["CLAUDE.md"]
    assert "matcher steps" in failures[0].evidence and result.incomplete


def test_the_per_file_cap_stops_a_rule_and_says_so(tmp_path: Path) -> None:
    (tmp_path / "CLAUDE.md").write_text("hit\n" * (MAX_FINDINGS_PER_FILE + 20), encoding="utf-8")
    rule_file = tmp_path / "r.yml"
    rule_file.write_text(textwrap.dedent("""\
        schemaVersion: custom-rules-v1
        rules:
          - id: CUSTOM-HIT-001
            title: t
            severity: low
            target: instruction
            remediation: r
            match: { path: text, regex: "^hit$", report: each-match }
    """), encoding="utf-8")
    run = evaluate.run(tmp_path, load_rule_file(rule_file))
    assert len(run.findings) == MAX_FINDINGS_PER_FILE == 100
    assert [n.kind for n in run.notices] == ["custom-rule-cap"]
    assert run.notices[0].path == "CLAUDE.md"


def test_the_scan_cap_stops_every_rule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "CLAUDE.md").write_text("hit\n" * 30, encoding="utf-8")
    rule_file = tmp_path / "r.yml"
    rule_file.write_text(textwrap.dedent("""\
        schemaVersion: custom-rules-v1
        rules:
          - id: CUSTOM-HIT-001
            title: t
            severity: low
            target: instruction
            remediation: r
            match: { path: text, regex: "hit", report: each-match }
    """), encoding="utf-8")
    monkeypatch.setattr(evaluate, "MAX_FINDINGS_PER_SCAN", 10)
    run = evaluate.run(tmp_path, load_rule_file(rule_file))
    assert len(run.findings) == 10
    assert "a scan reports at most 10 custom findings" in run.notices[-1].message
    assert evaluate.MAX_FINDINGS_PER_SCAN == 10 and evaluate.SCAN_BUDGET == 100_000_000


def test_a_rules_own_test_folder_is_not_read(tmp_path: Path) -> None:
    rules_dir = tmp_path / ".aak"
    (rules_dir / "acme.test").mkdir(parents=True)
    (rules_dir / "acme.yml").write_text(RULES_YML, encoding="utf-8")
    (rules_dir / "acme.test" / "CLAUDE.md").write_text("use --force\n", encoding="utf-8")
    (tmp_path / "CLAUDE.md").write_text("use --force\n", encoding="utf-8")
    run = evaluate.run(tmp_path, load_rule_file(rules_dir / "acme.yml"))
    assert {(f.rule_id, f.file_path) for f in run.findings} == {(FORCE_RULE, "CLAUDE.md")}


def test_custom_rules_never_move_aaks_own_counts(project: Path) -> None:
    import agent_audit_kit
    from agent_audit_kit.bundle import bundle_bytes
    from agent_audit_kit.output import owasp_report
    from agent_audit_kit.output.coverage_map import render_json

    def counts() -> tuple[object, ...]:
        return (
            len(RULES), bundle_bytes(), render_json(),
            owasp_report._build_coverage_map(owasp_report.OWASP_MCP, "owasp_mcp_references"),
        )

    before = counts()
    rules = load_rule_file(project / "rules" / "acme.yml")
    with lookup.active(rules):
        result = run_scan(project, custom_rules=rules)
        assert NPX_RULE in {f.rule_id for f in result.findings}
        assert counts() == before
        owasp_report.format_results(result)
    assert len(RULES) == agent_audit_kit.RULE_COUNT
    assert not any(rid.startswith("CUSTOM-") for rid in RULES)


def test_rule_show_explains_a_custom_rule(project: Path) -> None:
    result = CliRunner().invoke(cli, ["rule", "show", NPX_RULE, "--custom-rules", str(project / "rules" / "acme.yml")])
    assert result.exit_code == 0, result.output
    assert "npx launch without a version" in result.output
    assert "https://wiki.example.com/aak/npx" in result.output
    assert "--custom-rules" in result.output and f"--rules {NPX_RULE}" in result.output
    as_json = CliRunner().invoke(cli, ["rule", "show", SKILL_RULE, "--format", "json",
                                       "--custom-rules", str(project / "rules" / "acme.yml")])
    entry = json.loads(as_json.output)
    assert entry["origin"] == "custom" and entry["helpUri"] is None and entry["gating"] is True
    missing = CliRunner().invoke(cli, ["rule", "show", "CUSTOM-NOPE-001"])
    assert missing.exit_code == 2
