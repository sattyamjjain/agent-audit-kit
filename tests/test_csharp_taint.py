"""C# tool-handler data flow (`scanners/csharp_taint.py`, `_taint/_csharp.py`).

Each fixture under `tests/fixtures/taint/csharp/<sdk>/{vulnerable,negative}/`
marks the lines it expects reported in a trailing comment: `expect: <rule>` for
the data-flow arm, `fallback: <rule>` for the pattern arm without the grammar.
A negative directory marks no `expect:` line; the `fallback:` lines it marks are
the pattern arm's known false positives, which the data-flow arm removes.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.gating import HELD, UNMEASURED_CODE_FLOW, gates_build
from agent_audit_kit.scanners import _taint, csharp_taint
from agent_audit_kit.scanners._taint import _csharp

FIXTURES = Path(__file__).parent / "fixtures" / "taint" / "csharp"
SDKS = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()) if FIXTURES.is_dir() else []
_MARK_RE = re.compile(r"\b(expect|fallback):\s*((?:AAK-[A-Z0-9-]+[ ,]*)+)")
CS_RULES = (
    "AAK-TAINT-CSHARP-001", "AAK-TAINT-CSHARP-003", "AAK-TAINT-CSHARP-004",
    "AAK-TAINT-CSHARP-005", "AAK-TAINT-CSHARP-006",
)

requires_grammar = pytest.mark.skipif(not _taint.available("csharp"), reason="the [taint] extra's C# grammar is not installed")


def markers(root: Path, kind: str) -> set[tuple[str, str, int]]:
    out = set()
    for path in sorted(root.rglob("*.cs")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for found_kind, rules in _MARK_RE.findall(line):
                if found_kind == kind:
                    for rule in re.findall(r"AAK-[A-Z0-9-]+", rules):
                        out.add((rule, path.relative_to(root).as_posix(), number))
    return out


def reported(root: Path) -> set[tuple[str, str, int]]:
    findings, _files = csharp_taint.scan(root)
    return {(f.rule_id, f.file_path, f.line_number or 0) for f in findings}


@pytest.fixture
def no_grammar(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_csharp, "parser", lambda lang="csharp": None)


@requires_grammar
@pytest.mark.parametrize("sdk", SDKS)
def test_the_data_flow_arm_reports_exactly_the_expected_lines(sdk: str) -> None:
    for side in ("vulnerable", "negative"):
        root = FIXTURES / sdk / side
        assert reported(root) == markers(root, "expect"), f"{sdk}/{side}"
    assert markers(FIXTURES / sdk / "vulnerable", "expect")
    assert not markers(FIXTURES / sdk / "negative", "expect")


@pytest.mark.parametrize("sdk", SDKS)
def test_the_pattern_arm_reports_exactly_the_marked_lines(sdk: str, no_grammar: None) -> None:
    for side in ("vulnerable", "negative"):
        root = FIXTURES / sdk / side
        assert reported(root) == markers(root, "fallback"), f"{sdk}/{side}"


@requires_grammar
def test_data_flow_findings_name_the_handler_and_the_path() -> None:
    findings, _files = csharp_taint.scan(FIXTURES / "mcp-server-tool" / "vulnerable")
    assert findings and all(f.evidence.endswith("[data flow]") for f in findings)
    read = next(f for f in findings if f.rule_id == "AAK-TAINT-CSHARP-003" and "read_file" in f.evidence)
    assert 'MCP C# SDK [McpServerTool] tool "read_file"' in read.evidence
    hop = next(f for f in findings if f.rule_id == "AAK-TAINT-CSHARP-003" and "inside Store()" in f.evidence)
    assert "name -> target" in hop.evidence


def test_pattern_findings_say_the_grammar_is_missing(no_grammar: None) -> None:
    findings, _files = csharp_taint.scan(FIXTURES / "mcp-server-tool" / "vulnerable")
    assert findings and all(f.evidence.endswith(csharp_taint.FALLBACK_TAG) for f in findings)


def _scan_text(tmp_path: Path, text: str) -> list[tuple[str, int]]:
    (tmp_path / "Tools.cs").write_text(text, encoding="utf-8")
    findings, _files = csharp_taint.scan(tmp_path)
    return sorted((f.rule_id, f.line_number or 0) for f in findings)


_HEAD = "using ModelContextProtocol.Server;\npublic static class T {\n"


@requires_grammar
def test_a_process_start_info_set_after_it_is_made(tmp_path: Path) -> None:
    text = _HEAD + (
        "[McpServerTool]\npublic static void Run(string script) {\n"
        "var psi = new ProcessStartInfo();\n"
        "psi.FileName = \"pwsh\";\n"
        "psi.Arguments = \"-Command \" + script;\n"
        "Process.Start(psi);\n}\n"
        "[McpServerTool]\npublic static void Pick(string program) {\n"
        "var psi = new ProcessStartInfo();\n"
        "psi.FileName = program;\n}\n}\n"
    )
    assert _scan_text(tmp_path, text) == [("AAK-TAINT-CSHARP-001", 7), ("AAK-TAINT-CSHARP-001", 13)]


@requires_grammar
def test_a_binary_formatter_and_type_name_handling(tmp_path: Path) -> None:
    text = _HEAD + (
        "[McpServerTool]\npublic static object Load(string blob) {\n"
        "var bytes = Convert.FromBase64String(blob);\n"
        "return new BinaryFormatter().Deserialize(new MemoryStream(bytes));\n}\n"
        "[McpServerTool]\npublic static object Json(string json) {\n"
        "return JsonConvert.DeserializeObject(json, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto });\n}\n}\n"
    )
    assert _scan_text(tmp_path, text) == [("AAK-TAINT-CSHARP-006", 6), ("AAK-TAINT-CSHARP-006", 10)]


@requires_grammar
def test_ef_core_interpolated_calls_are_parameters(tmp_path: Path) -> None:
    text = _HEAD + (
        "[McpServerTool]\npublic static void Q(string name) {\n"
        "db.Users.FromSqlInterpolated($\"SELECT * FROM Users WHERE Name = {name}\");\n"
        "db.Database.ExecuteSqlRaw(\"DELETE FROM Users WHERE Name = '\" + name + \"'\");\n}\n}\n"
    )
    assert _scan_text(tmp_path, text) == [("AAK-TAINT-CSHARP-005", 6)]


@requires_grammar
def test_a_request_context_parameter_reads_its_arguments(tmp_path: Path) -> None:
    text = _HEAD + (
        "[McpServerTool]\npublic static void Run(RequestContext<CallToolRequestParams> context) {\n"
        "var path = context.Params.Arguments[\"path\"].GetString();\n"
        "File.Delete(path);\n"
        "File.Delete(context.Params.Name);\n}\n}\n"
    )
    assert _scan_text(tmp_path, text) == [("AAK-TAINT-CSHARP-003", 6)]


def test_every_csharp_rule_is_registered_and_held() -> None:
    for rule_id in CS_RULES:
        assert rule_id in RULES
        assert HELD[rule_id] is UNMEASURED_CODE_FLOW
        assert not gates_build(rule_id)
    assert set(_csharp.FAMILY.rule_of_bit.values()) == set(CS_RULES)


def test_the_csharp_grammar_loads_when_installed() -> None:
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_c_sharp")
    assert _csharp.load_parser() is not None
    assert _taint.grammar_status()["csharp"]["status"] == "data-flow"


def test_the_taint_extra_names_the_csharp_grammar_with_a_3_9_wheel() -> None:
    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib

    extra = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"]["optional-dependencies"]["taint"]
    assert "tree-sitter-c-sharp>=0.23.1; python_version >= '3.10'" in extra, extra
    assert "tree-sitter-c-sharp==0.23.1; python_version < '3.10'" in extra, extra


def test_build_output_directories_are_not_read(tmp_path: Path, no_grammar: None) -> None:
    for folder in ("bin", "obj"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "Tools.cs").write_text(
            _HEAD + "[McpServerTool]\npublic static void Run(string c) { Process.Start(c); }\n}\n", encoding="utf-8")
    findings, files = csharp_taint.scan(tmp_path)
    assert findings == [] and files == set()


@requires_grammar
def test_the_scan_says_which_analysis_ran(tmp_path: Path) -> None:
    (tmp_path / "Tools.cs").write_text(_HEAD + "[McpServerTool]\npublic static void Run(string c) { Process.Start(c); }\n}\n", encoding="utf-8")
    result = run_scan(tmp_path)
    assert result.analysis["csharp"]["status"] == "data-flow"
    assert (result.analysis["csharp"]["candidateFiles"], result.analysis["csharp"]["analysedFiles"]) == ("1", "1")
    assert any(f.rule_id == "AAK-TAINT-CSHARP-001" for f in result.findings)
