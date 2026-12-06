"""Java and Kotlin tool-handler data flow (`scanners/jvm_taint.py`, `_taint/_jvm.py`).

Each fixture under `tests/fixtures/taint/{java,kotlin}/<sdk>/{vulnerable,negative}/`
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
from agent_audit_kit.scanners import _taint, jvm_taint
from agent_audit_kit.scanners._taint import _jvm

FIXTURES = Path(__file__).parent / "fixtures" / "taint"
SDKS = sorted(
    p.relative_to(FIXTURES).as_posix()
    for lang in ("java", "kotlin") if (FIXTURES / lang).is_dir()
    for p in (FIXTURES / lang).iterdir() if p.is_dir()
)
_MARK_RE = re.compile(r"\b(expect|fallback):\s*((?:AAK-[A-Z0-9-]+[ ,]*)+)")
FILTER_RULE = "AAK-SPRING-AI-FILTER-EXPR-001"
JVM_RULES = ("AAK-TAINT-JVM-001", "AAK-TAINT-JVM-003", "AAK-TAINT-JVM-004", "AAK-TAINT-JVM-005", "AAK-TAINT-JVM-006")

requires_grammar = pytest.mark.skipif(
    not (_taint.available("java") and _taint.available("kotlin")),
    reason="the [taint] extra's Java and Kotlin grammars are not installed",
)


def markers(root: Path, kind: str) -> set[tuple[str, str, int]]:
    """(rule, file, line) for each `kind:` marker under `root`."""
    out = set()
    for path in sorted(root.rglob("*")):
        if path.suffix not in (".java", ".kt", ".kts", ".cs"):
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for found_kind, rules in _MARK_RE.findall(line):
                if found_kind == kind:
                    for rule in re.findall(r"AAK-[A-Z0-9-]+", rules):
                        out.add((rule, path.relative_to(root).as_posix(), number))
    return out


def reported(root: Path) -> set[tuple[str, str, int]]:
    findings, _files = jvm_taint.scan(root)
    return {(f.rule_id, f.file_path, f.line_number or 0) for f in findings}


@pytest.fixture
def no_grammar(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_jvm, "parser", lambda lang: None)


# -- every SDK, both arms -------------------------------------------------------------


@requires_grammar
@pytest.mark.parametrize("sdk", SDKS)
def test_the_data_flow_arm_reports_exactly_the_expected_lines(sdk: str) -> None:
    for side in ("vulnerable", "negative"):
        root = FIXTURES / sdk / side
        assert reported(root) == markers(root, "expect"), f"{sdk}/{side}"
    assert markers(FIXTURES / sdk / "vulnerable", "expect"), f"{sdk}: a vulnerable fixture expects nothing"
    assert not markers(FIXTURES / sdk / "negative", "expect"), f"{sdk}: a negative fixture expects a finding"


@pytest.mark.parametrize("sdk", SDKS)
def test_the_pattern_arm_reports_exactly_the_marked_lines(sdk: str, no_grammar: None) -> None:
    for side in ("vulnerable", "negative"):
        root = FIXTURES / sdk / side
        assert reported(root) == markers(root, "fallback"), f"{sdk}/{side}"


@requires_grammar
def test_data_flow_findings_say_which_arm_decided() -> None:
    findings, _files = jvm_taint.scan(FIXTURES / "java" / "spring-ai-tool" / "vulnerable")
    assert findings and all(f.evidence.endswith("[data flow]") for f in findings)
    run = next(f for f in findings if f.rule_id == "AAK-TAINT-JVM-001")
    assert 'Spring AI @Tool tool "run"' in run.evidence
    assert "to ProcessBuilder" in run.evidence


@requires_grammar
def test_a_helper_one_call_away_is_named_in_the_evidence() -> None:
    findings, _files = jvm_taint.scan(FIXTURES / "java" / "spring-ai-mcptool" / "vulnerable")
    hop = next(f for f in findings if f.rule_id == "AAK-TAINT-JVM-001")
    assert "inside runConverter()" in hop.evidence
    assert "file -> input" in hop.evidence


def test_pattern_findings_say_the_grammar_is_missing(no_grammar: None) -> None:
    findings, _files = jvm_taint.scan(FIXTURES / "java" / "spring-ai-tool" / "vulnerable")
    assert findings and all(f.evidence.endswith(jvm_taint.FALLBACK_TAG) for f in findings)


# -- shapes the fixtures do not cover --------------------------------------------------


def _scan_text(tmp_path: Path, name: str, text: str) -> list[tuple[str, int]]:
    (tmp_path / name).write_text(text, encoding="utf-8")
    findings, _files = jvm_taint.scan(tmp_path)
    return sorted((f.rule_id, f.line_number or 0) for f in findings)


_SPRING = "import org.springframework.ai.tool.annotation.Tool;\nclass T {\n"


@requires_grammar
def test_a_wildcard_import_of_the_spring_package_counts(tmp_path: Path) -> None:
    text = "import org.springframework.ai.tool.annotation.*;\nclass T {\n@Tool\nvoid run(String c) throws Exception { Runtime.getRuntime().exec(c); }\n}\n"
    assert _scan_text(tmp_path, "T.java", text) == [("AAK-TAINT-JVM-001", 4)]


@requires_grammar
def test_a_static_import_of_format_builds_sql(tmp_path: Path) -> None:
    text = (
        "import static java.lang.String.format;\n" + _SPRING
        + "@Tool\nvoid q(String n) throws Exception { stmt.executeQuery(format(\"SELECT * FROM t WHERE n = '%s'\", n)); }\n}\n"
    )
    assert _scan_text(tmp_path, "T.java", text) == [("AAK-TAINT-JVM-005", 5)]


@requires_grammar
def test_a_sanitizer_clears_the_argument(tmp_path: Path) -> None:
    text = _SPRING + "@Tool\nvoid run(String c) throws Exception { int n = Integer.parseInt(c); Runtime.getRuntime().exec(\"kill \" + n); }\n}\n"
    assert _scan_text(tmp_path, "T.java", text) == []


@requires_grammar
def test_a_fixed_host_url_only_chooses_the_path(tmp_path: Path) -> None:
    text = _SPRING + (
        "@Tool\nvoid a(String id) throws Exception { new URL(\"https://api.example.com/users/\" + id).openStream(); }\n"
        "@Tool\nvoid b(String host) throws Exception { new URL(\"https://\" + host + \"/users\").openStream(); }\n"
        "@Tool\nvoid c(String id) throws Exception { new URL(String.format(\"https://api.example.com/users/%s\", id)).openStream(); }\n}\n"
    )
    assert _scan_text(tmp_path, "T.java", text) == [("AAK-TAINT-JVM-004", 6)]


@requires_grammar
def test_a_command_list_built_in_a_variable_counts_whole(tmp_path: Path) -> None:
    text = _SPRING + "@Tool\nvoid run(String c) throws Exception { List<String> argv = List.of(\"sh\", \"-c\", c); new ProcessBuilder(argv).start(); }\n}\n"
    assert _scan_text(tmp_path, "T.java", text) == [("AAK-TAINT-JVM-001", 4)]


@requires_grammar
def test_a_string_builder_is_a_built_query(tmp_path: Path) -> None:
    text = _SPRING + (
        "@Tool\nvoid q(String n) throws Exception {\n"
        "StringBuilder sql = new StringBuilder(\"SELECT * FROM t WHERE n = '\");\n"
        "sql.append(n).append(\"'\");\n"
        "stmt.executeQuery(sql.toString());\n}\n}\n"
    )
    assert _scan_text(tmp_path, "T.java", text) == [("AAK-TAINT-JVM-005", 7)]


@requires_grammar
def test_jackson_default_typing_turns_read_value_into_a_sink(tmp_path: Path) -> None:
    body = _SPRING + "@Tool\nObject load(String json) throws Exception { return mapper.readValue(json, Object.class); }\n}\n"
    assert _scan_text(tmp_path, "A.java", body) == []
    (tmp_path / "A.java").unlink()
    typed = "// mapper.activateDefaultTyping(validator)\n" + body.replace("class T {", "class T {\nvoid init() { mapper.activateDefaultTyping(v); }")
    assert _scan_text(tmp_path, "B.java", typed) == [("AAK-TAINT-JVM-006", 6)]


@requires_grammar
def test_an_injected_parameter_is_not_a_source(tmp_path: Path) -> None:
    text = "import org.springaicommunity.mcp.annotation.McpTool;\nclass T {\n@McpTool\nvoid run(McpSyncServerExchange exchange, @McpProgressToken String token, int n) throws Exception {\nRuntime.getRuntime().exec(token);\nRuntime.getRuntime().exec(exchange.toString());\n}\n}\n"
    assert _scan_text(tmp_path, "T.java", text) == []


@requires_grammar
def test_kotlin_annotated_tools_and_string_templates(tmp_path: Path) -> None:
    text = (
        "import org.springframework.ai.tool.annotation.Tool\nimport java.io.File\n"
        "class T {\n@Tool(description = \"x\")\nfun write(name: String, body: String) {\n"
        "File(\"/srv/$name.txt\").writeText(body)\n}\n}\n"
    )
    assert _scan_text(tmp_path, "T.kt", text) == [("AAK-TAINT-JVM-003", 6)]


@requires_grammar
def test_a_kotlin_normalised_path_check_guards_the_read(tmp_path: Path) -> None:
    head = (
        "import org.springframework.ai.tool.annotation.Tool\nimport java.nio.file.Paths\n"
        "import kotlin.io.path.readText\nclass T {\nval root = Paths.get(\"/srv\")\n@Tool\n"
        "fun read(name: String): String {\nval target = root.resolve(name).normalize()\n"
    )
    unguarded = head + "return target.readText()\n}\n}\n"
    assert _scan_text(tmp_path, "A.kt", unguarded) == [("AAK-TAINT-JVM-003", 9)]
    (tmp_path / "A.kt").unlink()
    guarded = head + "if (!target.startsWith(root)) throw IllegalArgumentException()\nreturn target.readText()\n}\n}\n"
    assert _scan_text(tmp_path, "B.kt", guarded) == []


@requires_grammar
def test_a_check_on_a_path_that_was_not_normalised_guards_nothing(tmp_path: Path) -> None:
    text = _SPRING + (
        "@Tool\nString read(String name) throws Exception {\n"
        "Path target = ROOT.resolve(name);\n"
        "if (!target.startsWith(ROOT)) { throw new IllegalArgumentException(); }\n"
        "return Files.readString(target);\n}\n}\n"
    )
    assert _scan_text(tmp_path, "T.java", text) == [("AAK-TAINT-JVM-003", 7)]


# -- the registry, the gate, the grammar ------------------------------------------------


def test_every_jvm_rule_is_registered_and_held() -> None:
    for rule_id in JVM_RULES:
        assert rule_id in RULES
        assert HELD[rule_id] is UNMEASURED_CODE_FLOW
        assert not gates_build(rule_id)
    assert RULES[FILTER_RULE].cve_references == ["CVE-2026-22738"]
    assert gates_build(FILTER_RULE), "the filter-expression rule reads one narrow advisory shape and gates"


def test_the_engine_maps_every_sink_class_to_a_registered_rule() -> None:
    assert set(_jvm.FAMILY.rule_of_bit.values()) == {*JVM_RULES, FILTER_RULE}


def test_every_jvm_grammar_loads_when_installed() -> None:
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_java")
    pytest.importorskip("tree_sitter_kotlin")
    assert _jvm.load_parser("java") is not None
    assert _jvm.load_parser("kotlin") is not None
    status = _taint.grammar_status()
    assert status["java"]["status"] == status["kotlin"]["status"] == "data-flow"


def test_the_taint_extra_names_the_jvm_grammars() -> None:
    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib

    extra = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"]["optional-dependencies"]["taint"]
    assert "tree-sitter-java>=0.23" in extra, extra
    assert "tree-sitter-kotlin>=1.0" in extra, extra


@requires_grammar
def test_the_scan_says_which_analysis_ran(tmp_path: Path) -> None:
    (tmp_path / "T.java").write_text(_SPRING + "@Tool\nvoid run(String c) throws Exception { Runtime.getRuntime().exec(c); }\n}\n", encoding="utf-8")
    result = run_scan(tmp_path)
    assert result.analysis["java"]["status"] == "data-flow"
    assert (result.analysis["java"]["candidateFiles"], result.analysis["java"]["analysedFiles"]) == ("1", "1")


def test_without_the_grammar_the_scan_says_patterns_ran(tmp_path: Path, no_grammar: None) -> None:
    (tmp_path / "T.java").write_text(_SPRING + "@Tool\nvoid run(String c) throws Exception { Runtime.getRuntime().exec(c); }\n}\n", encoding="utf-8")
    result = run_scan(tmp_path)
    assert result.analysis["java"] == {"status": "pattern-fallback", "grammar": "", "candidateFiles": "1", "analysedFiles": "0"}


@requires_grammar
def test_a_file_over_the_node_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit.scanners._taint import _clike

    monkeypatch.setattr(_clike, "MAX_NODES", 50)
    (tmp_path / "T.java").write_text(_SPRING + "@Tool\nvoid run(String c) throws Exception { Runtime.getRuntime().exec(c); }\n}\n", encoding="utf-8")
    result = run_scan(tmp_path, rules=["AAK-TAINT-JVM-001"])
    assert not [f for f in result.findings if f.rule_id == "AAK-TAINT-JVM-001"]
    assert any(f.rule_id == "AAK-INTERNAL-SCANNER-FAIL" and f.file_path == "T.java" for f in result.findings)
