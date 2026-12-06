"""`aak rule test` and `aak rule validate`: annotated samples, line mapping, strict mode, exit codes."""

from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.custom_rules.testing import parse_annotation, run_tests

REPO = Path(__file__).resolve().parent.parent
EXAMPLES = REPO / "examples" / "custom-rules"
RULE = "CUSTOM-T-NPX-001"

RULE_FILE = f"""\
schemaVersion: custom-rules-v1
rules:
  - id: {RULE}
    title: npx without a version
    severity: high
    target: mcp-server
    remediation: Pin it.
    match:
      all:
        - {{ path: command, equals: npx }}
        - not: {{ path: "args[*]", regex: "@[0-9]" }}
"""


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")


def _sample(**servers: str) -> str:
    lines = ["{", '  "mcpServers": {']
    items = list(servers.items())
    for i, (annotation, server) in enumerate(items):
        if annotation.startswith("_"):
            lines.append(f"    {server}{',' if i < len(items) - 1 else ''}")
            continue
        lines.append(f"    // {annotation}")
        lines.append(f"    {server}{',' if i < len(items) - 1 else ''}")
    lines += ["  }", "}"]
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize("line, expected", [
    ("# ruleid: CUSTOM-A-001", ("ruleid", ["CUSTOM-A-001"])),
    ("  // ok: CUSTOM-A-001", ("ok", ["CUSTOM-A-001"])),
    ("/* todoruleid: CUSTOM-A-001, CUSTOM-B-002 */", ("todoruleid", ["CUSTOM-A-001", "CUSTOM-B-002"])),
    ("<!-- todook: CUSTOM-A-001 -->", ("todook", ["CUSTOM-A-001"])),
    ("# ruleid: AAK-MCP-001", None),
    ("# nothing to see", None),
    ('"ruleid: CUSTOM-A-001"', None),
    ("# ruleid:", None),
])
def test_annotations_parse(line: str, expected: tuple[str, list[str]] | None) -> None:
    assert parse_annotation(line) == expected


def test_a_long_annotation_line_parses_in_linear_time() -> None:
    import time

    started = time.process_time()
    parse_annotation("# ruleid: " + " " * 2_000_000 + "!")
    assert time.process_time() - started < 1.0


def test_a_passing_rule_and_its_line_mapping_in_json(tmp_path: Path) -> None:
    sample = _sample(**{
        f"ruleid: {RULE}": '"a": {"command": "npx", "args": ["-y", "pkg"]}',
        f"ok: {RULE}": '"b": {"command": "npx", "args": ["-y", "pkg@1.0.0"]}',
    })
    _write(tmp_path, {"r.yml": RULE_FILE, "r.test/.mcp.json": sample})
    report = run_tests([(tmp_path / "r.yml", "r.yml")], strict=True)
    assert report.exit_code == 0, report.as_dict()
    assert report.files[0].rules[0].expected == 1 and report.files[0].rules[0].ok == 1


def test_a_miss_an_ok_hit_and_an_unexpected_finding_fail(tmp_path: Path) -> None:
    sample = _sample(**{
        f"ruleid: {RULE}": '"a": {"command": "npx", "args": ["-y", "pkg@1.0.0"]}',
        f"ok: {RULE}": '"b": {"command": "npx", "args": ["-y", "pkg"]}',
        "_bare": '"c": {"command": "npx", "args": ["-y", "other"]}',
    })
    _write(tmp_path, {"r.yml": RULE_FILE, "r.test/.mcp.json": sample})
    report = run_tests([(tmp_path / "r.yml", "r.yml")])
    assert report.exit_code == 1
    assert report.files[0].rules[0].failures == [
        "expected a finding at .mcp.json:4",
        "reported at .mcp.json:6, which an ok: annotation marks clean",
        "reported at .mcp.json:7, which no annotation expects",
    ]


def test_todo_annotations_never_fail(tmp_path: Path) -> None:
    sample = _sample(**{
        f"todoruleid: {RULE}": '"a": {"command": "npx", "args": ["-y", "pkg@1.0.0"]}',
        f"todook: {RULE}": '"b": {"command": "npx", "args": ["-y", "pkg"]}',
    })
    _write(tmp_path, {"r.yml": RULE_FILE, "r.test/.mcp.json": sample})
    report = run_tests([(tmp_path / "r.yml", "r.yml")])
    assert report.exit_code == 0
    assert report.files[0].rules[0].todo == [
        "todoruleid at .mcp.json:4: known miss",
        "todook at .mcp.json:6: known false report",
    ]


def test_strict_fails_a_rule_without_both_kinds_of_annotation(tmp_path: Path) -> None:
    sample = _sample(**{f"ruleid: {RULE}": '"a": {"command": "npx", "args": ["-y", "pkg"]}'})
    _write(tmp_path, {"r.yml": RULE_FILE, "r.test/.mcp.json": sample, "s.yml": RULE_FILE.replace("T-NPX", "T-S")})
    lenient = run_tests([(tmp_path / "r.yml", "r.yml"), (tmp_path / "s.yml", "s.yml")])
    assert lenient.exit_code == 0
    assert "no s.test/ folder beside it" in lenient.files[1].notes[0]
    strict = run_tests([(tmp_path / "r.yml", "r.yml"), (tmp_path / "s.yml", "s.yml")], strict=True)
    assert strict.files[0].rules[0].failures == ["no ok: annotation tests it (--strict)"]
    assert strict.files[1].rules[0].failures == ["no s.test/ folder holds its tests (--strict)"]


def test_an_annotation_for_another_rule_is_noted(tmp_path: Path) -> None:
    sample = _sample(**{"ruleid: CUSTOM-OTHER-001": '"a": {"command": "uvx"}'})
    _write(tmp_path, {"r.yml": RULE_FILE, "r.test/.mcp.json": sample})
    report = run_tests([(tmp_path / "r.yml", "r.yml")])
    assert any("CUSTOM-OTHER-001 is not a rule of this file" in note for note in report.files[0].notes)


def test_a_symlink_in_the_test_folder_is_not_followed(tmp_path: Path) -> None:
    secret = tmp_path / "outside.json"
    secret.write_text('{"mcpServers": {"x": {"command": "npx", "args": ["p"]}}}', encoding="utf-8")
    _write(tmp_path, {"r.yml": RULE_FILE, "r.test/README.md": "samples\n"})
    os.symlink(secret, tmp_path / "r.test" / ".mcp.json")
    report = run_tests([(tmp_path / "r.yml", "r.yml")])
    assert report.exit_code == 0
    assert any("not a regular file" in note for note in report.files[0].notes)


def test_the_command_exits_by_the_worst_file(tmp_path: Path) -> None:
    sample = _sample(**{
        f"ruleid: {RULE}": '"a": {"command": "npx", "args": ["-y", "pkg"]}',
        f"ok: {RULE}": '"b": {"command": "uvx"}',
    })
    _write(tmp_path, {"r.yml": RULE_FILE, "r.test/.mcp.json": sample,
                      "bad.yml": "schemaVersion: custom-rules-v1\nrules:\n  - id: nope\n"})
    runner = CliRunner()
    ok = runner.invoke(cli, ["rule", "test", str(tmp_path / "r.yml"), "--strict"])
    assert ok.exit_code == 0, ok.output
    assert f"PASS {RULE} (1 ruleid, 1 ok)" in ok.output
    bad = runner.invoke(cli, ["rule", "test", str(tmp_path / "r.yml"), str(tmp_path / "bad.yml"), "--format", "json"])
    assert bad.exit_code == 2
    doc = json.loads(bad.output)
    assert doc["schemaVersion"] == "rule-test-v1" and doc["summary"]["invalidFiles"] == 1
    missing = runner.invoke(cli, ["rule", "test", str(tmp_path / "nowhere.yml")])
    assert missing.exit_code == 2


def test_validate_names_each_problem_by_line_and_exits_2(tmp_path: Path) -> None:
    _write(tmp_path, {"good.yml": RULE_FILE, "bad.yml": RULE_FILE.replace("severity: high", "severity: dire").replace(
        "target: mcp-server", "target: mcp-server\n    colour: red")})
    result = CliRunner().invoke(cli, ["rule", "validate", str(tmp_path / "good.yml"), str(tmp_path / "bad.yml")])
    assert result.exit_code == 2
    assert "good.yml: 1 rule(s) valid" in result.output
    assert "bad.yml:7: unknown key 'colour'" in result.output


def test_validate_and_test_read_the_configured_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sample = _sample(**{
        f"ruleid: {RULE}": '"a": {"command": "npx", "args": ["-y", "pkg"]}',
        f"ok: {RULE}": '"b": {"command": "uvx"}',
    })
    _write(tmp_path, {".aak/r.yml": RULE_FILE, ".aak/r.test/.mcp.json": sample,
                      ".agent-audit-kit.yml": "custom-rules: [.aak/*.yml]\n"})
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    assert runner.invoke(cli, ["rule", "validate"]).exit_code == 0
    assert runner.invoke(cli, ["rule", "test", "--strict"]).exit_code == 0
    (tmp_path / ".agent-audit-kit.yml").write_text("severity: low\n", encoding="utf-8")
    assert runner.invoke(cli, ["rule", "test"]).exit_code == 2


def test_the_examples_pass_strict() -> None:
    files = sorted(EXAMPLES.glob("*.yml"))
    assert len(files) == 5
    report = run_tests([(path, path.name) for path in files], strict=True)
    assert report.exit_code == 0, json.dumps(report.as_dict(), indent=2)
    targets = {"mcp-server", "hook", "skill", "instruction"}
    from agent_audit_kit.custom_rules import load_rule_file

    assert {load_rule_file(path)[0].target for path in files} == targets
