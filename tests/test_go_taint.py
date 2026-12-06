"""Go MCP tool-handler data flow (`scanners/go_taint.py`, `_taint/_go.py`).

Each fixture under `tests/fixtures/taint/go/<sdk>/{vulnerable,negative}/` marks
the lines it expects reported in a trailing `expect: <rule>` comment. A negative
directory marks none. Go has no pattern arm: without the grammar nothing is
reported and the scan says the handlers were not analysed.

The SDK shapes, as their own docs write them:
- mcp-go: `s.AddTool(mcp.NewTool(...), handler)` with
  `handler(ctx context.Context, request mcp.CallToolRequest)`, the
  `RequireString` / `GetString` / `GetArguments` / `BindArguments` helpers, and
  `mcp.NewTypedToolHandler(h)` for `h(ctx, request, args T)`
  (github.com/mark3labs/mcp-go, www/docs/pages/servers/tools.mdx and advanced.mdx).
- MCP Go SDK: `mcp.AddTool(server, &mcp.Tool{...}, handler)` with
  `handler(ctx, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error)`,
  and `server.AddTool(tool, h)` with the raw `ToolHandler`
  `h(ctx, req *mcp.CallToolRequest) (*mcp.CallToolResult, error)` reading
  `req.Params.Arguments` (github.com/modelcontextprotocol/go-sdk, docs/server.md
  and design/design.md).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.output.notices import analysis_notes
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.gating import HELD, UNMEASURED_CODE_FLOW, gates_build
from agent_audit_kit.scanners import _taint, go_taint
from agent_audit_kit.scanners._taint import _go

FIXTURES = Path(__file__).parent / "fixtures" / "taint" / "go"
SDKS = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir())
_MARK_RE = re.compile(r"\bexpect:\s*((?:AAK-[A-Z0-9-]+[ ,]*)+)")
GO_RULES = ("AAK-TAINT-GO-001", "AAK-TAINT-GO-003", "AAK-TAINT-GO-004", "AAK-TAINT-GO-005")

requires_grammar = pytest.mark.skipif(
    not _taint.available("go"), reason="the [taint] extra's Go grammar is not installed",
)


def markers(root: Path) -> set[tuple[str, str, int]]:
    """(rule, file, line) for each `expect:` marker under `root`."""
    out = set()
    for path in sorted(root.rglob("*.go")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for rules in _MARK_RE.findall(line):
                for rule in re.findall(r"AAK-[A-Z0-9-]+", rules):
                    out.add((rule, path.relative_to(root).as_posix(), number))
    return out


def reported(root: Path) -> set[tuple[str, str, int]]:
    findings, _files = go_taint.scan(root)
    return {(f.rule_id, f.file_path, f.line_number or 0) for f in findings}


@pytest.fixture
def no_grammar(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_go, "parser", lambda lang="go": None)


def _scan_text(tmp_path: Path, text: str, name: str = "main.go") -> list[tuple[str, int]]:
    (tmp_path / name).write_text(text, encoding="utf-8")
    findings, _files = go_taint.scan(tmp_path)
    return sorted((f.rule_id, f.line_number or 0) for f in findings)


_MCPGO = (
    "package main\n\nimport (\n\t\"context\"\n\t\"database/sql\"\n\t\"encoding/json\"\n\t\"fmt\"\n"
    "\t\"net/http\"\n\t\"os\"\n\t\"os/exec\"\n\t\"path/filepath\"\n\t\"strings\"\n\n"
    "\t\"github.com/mark3labs/mcp-go/mcp\"\n\t\"github.com/mark3labs/mcp-go/server\"\n)\n\n"
    "var db *sql.DB\n\n"
)
_HEAD_LINES = _MCPGO.count("\n")


def _handler(body: str, signature: str = "ctx context.Context, request mcp.CallToolRequest") -> str:
    """An mcp-go tool registered with an inline handler whose body starts on line
    `_HEAD_LINES + 3`."""
    return (
        _MCPGO + "func main() {\n\ts := server.NewMCPServer(\"x\", \"1\")\n"
        f"\ts.AddTool(mcp.NewTool(\"t\"), func({signature}) (*mcp.CallToolResult, error) {{\n"
        + body + "\t\treturn nil, nil\n\t})\n}\n"
    )


_BODY = _HEAD_LINES + 4


# -- every SDK shape ------------------------------------------------------------------


@requires_grammar
@pytest.mark.parametrize("sdk", SDKS)
def test_the_data_flow_arm_reports_exactly_the_expected_lines(sdk: str) -> None:
    for side in ("vulnerable", "negative"):
        root = FIXTURES / sdk / side
        assert reported(root) == markers(root), f"{sdk}/{side}"
    assert markers(FIXTURES / sdk / "vulnerable"), f"{sdk}: a vulnerable fixture expects nothing"
    assert not markers(FIXTURES / sdk / "negative"), f"{sdk}: a negative fixture expects a finding"


def test_every_sdk_shape_has_a_fixture_pair() -> None:
    assert SDKS == ["go-sdk-raw", "go-sdk-typed", "mcp-go"]
    for sdk in SDKS:
        assert (FIXTURES / sdk / "vulnerable" / "main.go").is_file()
        assert (FIXTURES / sdk / "negative" / "main.go").is_file()


@requires_grammar
def test_data_flow_findings_say_which_arm_decided_and_name_the_tool() -> None:
    findings, _files = go_taint.scan(FIXTURES / "mcp-go" / "vulnerable")
    assert findings and all(f.evidence.endswith("[data flow]") for f in findings)
    run = next(f for f in findings if f.rule_id == "AAK-TAINT-GO-001")
    assert 'mcp-go AddTool tool "run"' in run.evidence
    assert "request.RequireString -> command" in run.evidence and "to exec.Command" in run.evidence


@requires_grammar
def test_a_helper_one_call_away_is_named_in_the_evidence() -> None:
    findings, _files = go_taint.scan(FIXTURES / "go-sdk-typed" / "vulnerable")
    hop = next(f for f in findings if f.rule_id == "AAK-TAINT-GO-003")
    assert "inside save()" in hop.evidence
    assert 'MCP Go SDK mcp.AddTool tool "write"' in hop.evidence


# -- without the grammar ------------------------------------------------------------------


def test_without_the_grammar_no_go_file_is_analysed(no_grammar: None) -> None:
    for sdk in SDKS:
        assert reported(FIXTURES / sdk / "vulnerable") == set(), sdk


def test_without_the_grammar_the_scan_says_go_was_not_analysed(tmp_path: Path, no_grammar: None) -> None:
    (tmp_path / "main.go").write_text(_handler('\t\tc, _ := request.RequireString("c")\n\t\t_ = exec.Command(c).Run()\n'), encoding="utf-8")
    result = run_scan(tmp_path)
    assert result.analysis["go"] == {"status": "not-analysed", "grammar": "", "candidateFiles": "1", "analysedFiles": "0"}
    (note,) = [line for line in analysis_notes(result.analysis) if " Go " in line]
    assert "were not traced" in note and "agent-audit-kit[taint]" in note


@requires_grammar
def test_the_scan_says_which_analysis_ran(tmp_path: Path) -> None:
    (tmp_path / "main.go").write_text(_handler('\t\tc, _ := request.RequireString("c")\n\t\t_ = exec.Command(c).Run()\n'), encoding="utf-8")
    result = run_scan(tmp_path)
    assert result.analysis["go"]["status"] == "data-flow"
    assert result.analysis["go"]["grammar"].startswith("tree-sitter-go ")
    assert (result.analysis["go"]["candidateFiles"], result.analysis["go"]["analysedFiles"]) == ("1", "1")


# -- shapes the fixtures do not cover --------------------------------------------------------


@requires_grammar
def test_a_file_that_imports_neither_sdk_is_not_read(tmp_path: Path) -> None:
    text = _handler('\t\tc, _ := request.RequireString("c")\n\t\t_ = exec.Command(c).Run()\n')
    text = text.replace("github.com/mark3labs/mcp-go", "example.com/othermcp")
    assert _scan_text(tmp_path, text) == []


@requires_grammar
def test_a_structured_handler_wrapper_seeds_its_third_parameter(tmp_path: Path) -> None:
    text = _MCPGO + (
        "type In struct{ Path string }\n"
        "func main() {\n\ts := server.NewMCPServer(\"x\", \"1\")\n"
        "\ts.AddTool(mcp.NewTool(\"t\"), mcp.NewStructuredToolHandler(h))\n}\n"
        "func h(ctx context.Context, request mcp.CallToolRequest, in In) (any, error) {\n"
        "\treturn os.ReadFile(in.Path)\n}\n"
    )
    assert _scan_text(tmp_path, text) == [("AAK-TAINT-GO-003", _HEAD_LINES + 7)]


@requires_grammar
def test_a_method_value_handler_is_read(tmp_path: Path) -> None:
    text = _MCPGO + (
        "type H struct{}\n"
        "func (h *H) run(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {\n"
        "\tc := request.GetString(\"c\", \"\")\n\treturn nil, exec.Command(\"bash\", \"-c\", c).Run()\n}\n"
        "func main() {\n\th := &H{}\n\ts := server.NewMCPServer(\"x\", \"1\")\n\ts.AddTool(mcp.NewTool(\"t\"), h.run)\n}\n"
    )
    assert _scan_text(tmp_path, text) == [("AAK-TAINT-GO-001", _HEAD_LINES + 4)]


@requires_grammar
def test_json_unmarshal_and_a_decoder_carry_the_arguments(tmp_path: Path) -> None:
    body = (
        "\t\tvar a struct{ U string }\n"
        "\t\traw, _ := json.Marshal(request.GetArguments())\n"
        "\t\t_ = json.Unmarshal(raw, &a)\n"
        "\t\t_, _ = http.Get(a.U)\n"
        "\t\tvar b struct{ P string }\n"
        "\t\t_ = json.NewDecoder(strings.NewReader(string(raw))).Decode(&b)\n"
        "\t\t_, _ = os.Open(b.P)\n"
    )
    assert _scan_text(tmp_path, _handler(body)) == [("AAK-TAINT-GO-003", _BODY + 6), ("AAK-TAINT-GO-004", _BODY + 3)]


@requires_grammar
def test_a_fixed_host_in_a_concatenation_or_format_only_chooses_the_path(tmp_path: Path) -> None:
    body = (
        "\t\tid := request.GetString(\"id\", \"\")\n"
        "\t\t_, _ = http.Get(\"https://api.example.com/users/\" + id)\n"
        "\t\t_, _ = http.Get(fmt.Sprintf(\"https://api.example.com/users/%s\", id))\n"
        "\t\t_, _ = http.Get(\"https://\" + id + \"/users\")\n"
        "\t\t_, _ = http.NewRequest(\"GET\", fmt.Sprintf(\"%s/users\", id), nil)\n"
    )
    assert _scan_text(tmp_path, _handler(body)) == [("AAK-TAINT-GO-004", _BODY + 3), ("AAK-TAINT-GO-004", _BODY + 4)]


@requires_grammar
def test_a_declared_client_and_the_default_client_are_sinks(tmp_path: Path) -> None:
    body = (
        "\t\tu := request.GetString(\"u\", \"\")\n"
        "\t\tclient := &http.Client{}\n"
        "\t\t_, _ = client.Post(u, \"text/plain\", nil)\n"
        "\t\t_, _ = http.DefaultClient.Head(u)\n"
        "\t\tother := newThing()\n"
        "\t\t_, _ = other.Get(u)\n"
    )
    assert _scan_text(tmp_path, _handler(body)) == [("AAK-TAINT-GO-004", _BODY + 2), ("AAK-TAINT-GO-004", _BODY + 3)]


@requires_grammar
def test_sql_counts_only_a_built_query_in_a_database_sql_file(tmp_path: Path) -> None:
    body = (
        "\t\tn := request.GetString(\"n\", \"\")\n"
        "\t\t_, _ = db.Query(\"SELECT 1 WHERE n = '\" + n + \"'\")\n"
        "\t\tvar sb strings.Builder\n"
        "\t\tfmt.Fprintf(&sb, \"DELETE FROM t WHERE n = '%s'\", n)\n"
        "\t\t_, _ = db.Exec(sb.String())\n"
        "\t\t_, _ = db.Exec(n)\n"
        "\t\t_, _ = db.Exec(\"DELETE FROM t WHERE n = ?\", n)\n"
        "\t\t_, _ = db.Prepare(strings.Join([]string{\"SELECT\", n}, \" \"))\n"
    )
    assert _scan_text(tmp_path, _handler(body)) == [
        ("AAK-TAINT-GO-005", _BODY + 1), ("AAK-TAINT-GO-005", _BODY + 4), ("AAK-TAINT-GO-005", _BODY + 7),
    ]
    (tmp_path / "main.go").unlink()
    no_sql_import = _handler(body).replace("\t\"database/sql\"\n", "")
    assert _scan_text(tmp_path, no_sql_import) == []


@requires_grammar
def test_filepath_base_clears_the_path_and_a_containment_named_check_guards_it(tmp_path: Path) -> None:
    body = (
        "\t\tname := request.GetString(\"n\", \"\")\n"
        "\t\t_, _ = os.ReadFile(filepath.Join(\"/srv\", filepath.Base(name)))\n"
        "\t\tother := request.GetString(\"o\", \"\")\n"
        "\t\tif !isWithinRoot(other) {\n\t\t\treturn nil, nil\n\t\t}\n"
        "\t\t_ = os.Remove(other)\n"
        "\t\t_ = os.Remove(name)\n"
    )
    assert _scan_text(tmp_path, _handler(body)) == [("AAK-TAINT-GO-003", _BODY + 7)]


@requires_grammar
def test_a_check_on_a_path_that_was_not_cleaned_guards_nothing(tmp_path: Path) -> None:
    body = (
        "\t\tfull := \"/srv/\" + request.GetString(\"n\", \"\")\n"
        "\t\tif !strings.HasPrefix(full, \"/srv/\") {\n\t\t\treturn nil, nil\n\t\t}\n"
        "\t\t_, _ = os.ReadFile(full)\n"
    )
    assert _scan_text(tmp_path, _handler(body)) == [("AAK-TAINT-GO-003", _BODY + 4)]


@requires_grammar
def test_number_getters_and_the_tool_name_are_not_sources(tmp_path: Path) -> None:
    body = (
        "\t\tn := request.GetInt(\"n\", 1)\n"
        "\t\tok := request.RequireBool(\"ok\")\n"
        "\t\t_ = exec.Command(\"sh\", \"-c\", fmt.Sprint(n, ok)).Run()\n"
        "\t\t_, _ = os.ReadFile(request.Params.Name)\n"
    )
    assert _scan_text(tmp_path, _handler(body)) == []


@requires_grammar
def test_an_unknown_package_function_returns_nothing_followed(tmp_path: Path) -> None:
    body = "\t\tc := request.GetString(\"c\", \"\")\n\t\t_ = exec.Command(allowlist.Lookup(c)).Run()\n"
    assert _scan_text(tmp_path, _handler(body).replace("\t\"strings\"\n", "\t\"strings\"\n\t\"example.com/allowlist\"\n")) == []


@requires_grammar
def test_a_file_over_the_node_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit.scanners._taint import _clike

    monkeypatch.setattr(_clike, "MAX_NODES", 50)
    (tmp_path / "main.go").write_text(_handler('\t\tc, _ := request.RequireString("c")\n\t\t_ = exec.Command(c).Run()\n'), encoding="utf-8")
    result = run_scan(tmp_path, rules=["AAK-TAINT-GO-001"])
    assert not [f for f in result.findings if f.rule_id == "AAK-TAINT-GO-001"]
    assert any(f.rule_id == "AAK-INTERNAL-SCANNER-FAIL" and f.file_path == "main.go" for f in result.findings)


# -- the registry, the gate, the grammar --------------------------------------------------


def test_every_go_rule_is_registered_and_held() -> None:
    for rule_id in GO_RULES:
        assert rule_id in RULES
        assert HELD[rule_id] is UNMEASURED_CODE_FLOW
        assert not gates_build(rule_id)
        assert "needs the `taint` extra's Go grammar" in RULES[rule_id].limitations


def test_the_engine_maps_every_sink_class_to_a_go_rule() -> None:
    assert set(_go.FAMILY.rule_of_bit.values()) == set(GO_RULES)


def test_the_go_grammar_loads_when_installed() -> None:
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_go")
    assert _go.load_parser() is not None
    assert _taint.grammar_status()["go"]["status"] == "data-flow"


def test_the_taint_extra_names_the_go_and_rust_grammars() -> None:
    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib

    extra = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"]["optional-dependencies"]["taint"]
    for grammar in ("tree-sitter-go", "tree-sitter-rust"):
        assert f"{grammar}>=0.23; python_version >= '3.10'" in extra, extra
    # py-tree-sitter 0.23.2, the newest for Python 3.9, loads only ABI 14 grammars.
    assert "tree-sitter-go>=0.23,<0.24; python_version < '3.10'" in extra, extra
    assert "tree-sitter-rust>=0.23,<0.23.3; python_version < '3.10'" in extra, extra
