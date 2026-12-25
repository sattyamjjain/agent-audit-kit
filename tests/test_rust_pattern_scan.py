"""Rust MCP tool-handler data flow and sink patterns (`scanners/rust_pattern_scan.py`).

A `.rs` file is read only when it holds `#[tool`, `tool_router`,
`ServerHandler` or `rmcp::`. With the `taint` extra's Rust grammar the
data-flow arm (`_taint/_rust.py`) decides a file whose rmcp tool handlers it
recognises: an rmcp `#[tool]` method's `Parameters` (and the older
`#[tool(param)]` / `#[tool(aggr)]` parameters), and `request.arguments` in an
`impl ServerHandler`'s `call_tool`, as rmcp's own docs write them
(docs.rs/rmcp: `handler::server::wrapper::Parameters`, `attr.tool_router`,
`ServerHandler::call_tool(&self, request: CallToolRequestParams, context)`).
A file it does not decide is pattern-matched line by line: `Command::new` or
`.arg` given a `format!` string (AAK-TAINT-001), and a `sql!`, `query!` or
`query_as!` macro given a `format!` string or a concatenation (AAK-TAINT-005).

It used to report every `unsafe` block in a file that said `mcp` or `tool` as
AAK-TAINT-002, CRITICAL, "Tool parameter flows to eval/exec". Rust has no eval
and an `unsafe` block says nothing about where a tool's input goes, so that arm
is gone, on both paths, and the tests below keep it gone.

Each fixture under `tests/fixtures/taint/rust/<shape>/{vulnerable,negative}/`
marks the lines it expects in a trailing comment: `expect: <rule>` for the
data-flow arm, `fallback: <rule>` for the pattern arm without the grammar.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.gating import gates_build
from agent_audit_kit.scanners import _taint, rust_pattern_scan
from agent_audit_kit.scanners._taint import _rust
from agent_audit_kit.scanners.rust_pattern_scan import scan

SHELL_RULE = "AAK-TAINT-001"
EVAL_RULE = "AAK-TAINT-002"
PATH_RULE = "AAK-TAINT-003"
HTTP_RULE = "AAK-TAINT-004"
SQL_RULE = "AAK-TAINT-005"

FIXTURES = Path(__file__).parent / "fixtures" / "taint" / "rust"
SHAPES = sorted(p.name for p in FIXTURES.iterdir() if (p / "vulnerable").is_dir())
_MARK_RE = re.compile(r"\b(expect|fallback):\s*((?:AAK-[A-Z0-9-]+[ ,]*)+)")

requires_grammar = pytest.mark.skipif(
    not _taint.available("rust"), reason="the [taint] extra's Rust grammar is not installed",
)

# A tool method in the shape the rmcp SDK writes it.
_HEAD = (
    "use rmcp::handler::server::wrapper::Parameters;\n"
    "use rmcp::{tool, tool_router};\n"
    "use std::process::Command;\n"
    "\n"
    "#[tool_router]\n"
    "impl Server {\n"
    '    #[tool(description = "Runs a step")]\n'
    "    fn step(&self, Parameters(Args { cmd, path, title }): Parameters<Args>) -> String {\n"
)
_TAIL = "        String::new()\n    }\n}\n"
_BODY_LINE = _HEAD.count("\n") + 1


@pytest.fixture
def no_grammar(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_rust, "parser", lambda lang="rust": None)


def _project(tmp_path: Path, body: str, rel: str = "src/server.rs", head: str = _HEAD, tail: str = _TAIL) -> Path:
    target = tmp_path / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(head + body + tail)
    return tmp_path


def _found(root: Path) -> list[tuple[str, int | None]]:
    findings, _files = scan(root)
    return [(f.rule_id, f.line_number) for f in findings]


def markers(root: Path, kind: str) -> set[tuple[str, str, int]]:
    out = set()
    for path in sorted(root.rglob("*.rs")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for found_kind, rules in _MARK_RE.findall(line):
                if found_kind == kind:
                    for rule in re.findall(r"AAK-[A-Z0-9-]+", rules):
                        out.add((rule, path.relative_to(root).as_posix(), number))
    return out


def reported(root: Path) -> set[tuple[str, str, int]]:
    findings, _files = scan(root)
    return {(f.rule_id, f.file_path, f.line_number or 0) for f in findings}


# ---------------------------------------------------------------------------
# Every rmcp shape, both arms
# ---------------------------------------------------------------------------


@requires_grammar
@pytest.mark.parametrize("shape", SHAPES)
def test_the_data_flow_arm_reports_exactly_the_expected_lines(shape: str) -> None:
    for side in ("vulnerable", "negative"):
        root = FIXTURES / shape / side
        assert reported(root) == markers(root, "expect"), f"{shape}/{side}"
    assert markers(FIXTURES / shape / "vulnerable", "expect"), f"{shape}: a vulnerable fixture expects nothing"
    assert not markers(FIXTURES / shape / "negative", "expect"), f"{shape}: a negative fixture expects a finding"


@pytest.mark.parametrize("shape", SHAPES)
def test_the_pattern_arm_reports_exactly_the_marked_lines(shape: str, no_grammar: None) -> None:
    for side in ("vulnerable", "negative"):
        root = FIXTURES / shape / side
        assert reported(root) == markers(root, "fallback"), f"{shape}/{side}"


def test_every_rmcp_shape_has_a_fixture_pair() -> None:
    assert SHAPES == ["rmcp-server-handler", "rmcp-tool-router"]
    for shape in SHAPES:
        assert list((FIXTURES / shape / "vulnerable").rglob("*.rs"))
        assert list((FIXTURES / shape / "negative").rglob("*.rs"))


@pytest.mark.parametrize("grammar", [True, False], ids=["data-flow", "patterns"])
def test_a_server_whose_tools_only_use_unsafe_is_clean_on_both_arms(
    grammar: bool, monkeypatch: pytest.MonkeyPatch,
) -> None:
    if grammar and not _taint.available("rust"):
        pytest.skip("the [taint] extra's Rust grammar is not installed")
    if not grammar:
        monkeypatch.setattr(_rust, "parser", lambda lang="rust": None)
    root = FIXTURES / "unsafe-only" / "negative"
    findings, files = scan(root)
    assert findings == [] and files == {"src/lib.rs"}
    result = run_scan(project_root=root)
    assert not [f for f in result.findings if f.rule_id.startswith("AAK-TAINT-")]


@requires_grammar
def test_data_flow_findings_say_which_arm_decided() -> None:
    findings, _files = scan(FIXTURES / "rmcp-tool-router" / "vulnerable")
    assert findings and all(f.evidence.endswith("[data flow]") for f in findings)
    run = next(f for f in findings if f.line_number == 41)
    assert 'rmcp #[tool] tool "run"' in run.evidence and "to Command::arg" in run.evidence
    named = next(f for f in findings if f.rule_id == PATH_RULE)
    assert 'tool "write_note"' in named.evidence
    hop = next(f for f in findings if "libc::system" in f.evidence)
    assert "inside shell()" in hop.evidence


@requires_grammar
def test_the_server_handler_evidence_names_the_request_arguments() -> None:
    findings, _files = scan(FIXTURES / "rmcp-server-handler" / "vulnerable")
    shell = next(f for f in findings if f.rule_id == SHELL_RULE)
    assert "rmcp ServerHandler::call_tool tool handler" in shell.evidence
    assert "request.arguments -> args -> program" in shell.evidence


def test_pattern_findings_say_the_grammar_is_missing(no_grammar: None) -> None:
    findings, _files = scan(FIXTURES / "rmcp-tool-router" / "vulnerable")
    assert findings and all(f.evidence.endswith(rust_pattern_scan.FALLBACK_TAG) for f in findings)


@requires_grammar
def test_a_marked_file_with_no_handler_is_pattern_matched_and_says_why(tmp_path: Path) -> None:
    head = "use rmcp::model::CallToolResult;\nuse std::process::Command;\npub fn step(cmd: &str) -> String {\n"
    root = _project(tmp_path, '        let out = Command::new(format!("{}", cmd)).output();\n', head=head, tail="    String::new()\n}\n")
    (finding,), _files = scan(root)
    assert finding.rule_id == SHELL_RULE and finding.evidence.endswith(rust_pattern_scan.UNRECOGNISED_TAG)


# ---------------------------------------------------------------------------
# Shapes the fixtures do not cover (data flow)
# ---------------------------------------------------------------------------


@requires_grammar
@pytest.mark.parametrize(("body", "rule_id"), [
    ('let mut c = Command::new("sh");\n        c.arg("-c");\n        c.arg(&cmd);\n', SHELL_RULE),
    ('let out = Command::new("bash").args(["-c", &cmd]).output();\n', SHELL_RULE),
    ('let out = Command::new("sh").args(vec!["-c", &cmd]).output();\n', SHELL_RULE),
    ('let out = Command::new("sh").arg("-c").arg(format!("ls {path}")).output();\n', SHELL_RULE),
    ('let out = tokio::process::Command::new(&cmd).output();\n', SHELL_RULE),
    ('let f = std::fs::OpenOptions::new().write(true).open(&path);\n', PATH_RULE),
    ('let f = std::fs::File::create(std::path::PathBuf::from(&path));\n', PATH_RULE),
    ('let r = reqwest::Client::new().get(&path).send();\n', HTTP_RULE),
    ('let rows = sqlx::query_as::<_, Row>(&format!("SELECT * FROM t WHERE x = \'{}\'", title));\n', SQL_RULE),
    ('let mut q = String::from("SELECT * FROM t WHERE x = \'");\n        q.push_str(&title);\n        self.conn.execute(&q, []);\n', SQL_RULE),
    ('let rows = query!(&format!("SELECT body FROM notes WHERE title = \'{}\'", title));\n', SQL_RULE),
])
def test_each_data_flow_shape_is_reported(tmp_path: Path, body: str, rule_id: str) -> None:
    root = _project(tmp_path, "        " + body)
    assert [rule for rule, _line in _found(root)] == [rule_id]


@requires_grammar
@pytest.mark.parametrize("body", [
    'let out = Command::new("ls").arg(&path).output();\n',
    'let mut c = Command::new("sh");\n        c.arg(&cmd);\n',
    'let r = reqwest::get(format!("https://api.example.com/items/{}", path));\n',
    'let rows = sqlx::query("SELECT * FROM t WHERE x = ?").bind(&title);\n',
    'let n = title.parse::<u32>().unwrap_or(0);\n        let out = Command::new("sh").arg("-c").arg(format!("sleep {}", n)).output();\n',
    'let rows = self.conn.execute(&title, []);\n',
    'let entries = std::fs::read_dir(&path);\n',
    'let pid = unsafe { libc::getpid() };\n',
])
def test_a_safe_or_unread_shape_is_not_reported(tmp_path: Path, body: str) -> None:
    root = _project(tmp_path, "        " + body)
    assert _found(root) == []


# What a shell named as the program runs as its script, read as the TypeScript
# arm reads an argument array (`_ts._Unit._posix_script`), with the Rust arm's
# own differences: it reads through `env`, takes a non-literal before `-c` as an
# option, reads every non-literal after a non-literal script, and after a
# literal one the operands it may run (`_rust._runs_operands`).
_CONST_SCRIPT = 'const SCRIPT: &str = "git log -1";\n        '


@requires_grammar
@pytest.mark.parametrize("body", [
    # Read since this arm read a shell's options: a cluster, a shell named by
    # any path, cmd's `/k`, PowerShell's `-e` and `-ec`, flags in any case,
    # bare `env`, and a cluster through env.
    'let out = Command::new("bash").args(["-lc", &cmd]).output();',
    'let out = Command::new("bash").args(["-euc", &cmd]).output();',
    'let out = Command::new("/usr/local/bin/zsh").arg("-c").arg(&cmd).output();',
    'let out = Command::new("C:\\\\Windows\\\\System32\\\\cmd.exe").args(["/C", &cmd]).output();',
    'let out = Command::new("cmd").args(["/k", &cmd]).output();',
    'let out = Command::new("cmd").args(["/K", &cmd]).output();',
    'let out = Command::new("pwsh").args(["-NoProfile", "-e", &cmd]).output();',
    'let out = Command::new("pwsh").args(["-ec", &cmd]).output();',
    'let out = Command::new("powershell.exe").args(["-COMMAND", &cmd]).output();',
    'let out = Command::new("PowerShell").args(["-Command", &cmd]).output();',
    'let out = Command::new("CMD.EXE").args(["/c", &cmd]).output();',
    'let out = Command::new("env").args(["bash", "-c", &cmd]).output();',
    'let out = Command::new("/usr/bin/env").args(["-i", "PATH=/usr/bin", "bash", "-lc", &cmd]).output();',
    # Read before, and still: options and their values before the `-c`, a
    # `--` after it, a non-literal before it, what follows a script held in a
    # constant or a literal script that may run it, and env's options, a
    # program env runs that is not a shell, or one named through a variable.
    'let out = Command::new("bash").args(["-o", "pipefail", "-c", &cmd]).output();',
    'let out = Command::new("bash").args(["--rcfile", "/dev/null", "-c", &cmd]).output();',
    'let out = Command::new("sh").args(["-c", "--", &cmd]).output();',
    'let out = Command::new("sh").arg(&path).arg("-c").arg(&cmd).output();',
    _CONST_SCRIPT + 'let out = Command::new("sh").arg("-c").arg(SCRIPT).arg(&cmd).output();',
    _CONST_SCRIPT + 'let out = Command::new("sh").args(["-c", SCRIPT, "sh", &cmd]).output();',
    'let out = Command::new("sh").args(["-c", r#"eval "$1""#, "sh", &cmd]).output();',
    'let out = Command::new("sh").args(["-c", r#""$1" --version"#, "sh", &cmd]).output();',
    'let out = Command::new("sh").args(["-c", r#"echo "$1" | sh"#, "sh", &cmd]).output();',
    'let out = Command::new("sh").args(["-c", r#"cd "$1" && make"#, "sh", &cmd]).output();',
    'let out = Command::new("bash").args(["-c", r#"for a; do eval "$a"; done"#, "sh", &cmd]).output();',
    'let out = Command::new("sh").args(["-c", r#"git -c "$1" status"#, "sh", &cmd]).output();',
    'let out = Command::new("sh").args(["-c", r#"git log $1"#, "sh", &cmd]).output();',
    'let out = Command::new("/usr/bin/env").args(["-u", "HOME", "sh", "-c", &cmd]).output();',
    'let out = Command::new("/usr/bin/env").args(["python3", "-c", &cmd]).output();',
    'let out = Command::new("/usr/bin/env").arg(&path).arg("-c").arg(&cmd).output();',
    'let out = Command::new("cmd").args(["/c", "dir", &cmd]).output();',
    'let out = Command::new("cmd").args(["-c", &cmd]).output();',
    'let out = Command::new("pwsh").args(["-NoProfile", "-Command", &cmd]).output();',
    'let out = Command::new("pwsh").args(["/c", &cmd]).output();',
    'let mut c = Command::new("sh");\n        c.arg("-x");\n        c.arg("-c");\n        c.arg(&cmd);',
    'let mut c = Command::new("sh").arg("-l");\n        c.arg("-c").arg(&cmd);',
])
def test_the_script_a_shell_is_given(tmp_path: Path, body: str) -> None:
    root = _project(tmp_path, "        " + body + "\n")
    assert [rule for rule, _line in _found(root)] == [SHELL_RULE]


@requires_grammar
@pytest.mark.parametrize("body", [
    # What follows a POSIX shell's script is its `$0`, `$1` and on: not read
    # after a literal script that reads none, or each only as a quoted argument
    # of a command that takes it as data.
    'let out = Command::new("sh").args(["-c", r#"git log "$1""#, "sh", &cmd]).output();',
    'let out = Command::new("sh").args(["-c", r#"git log "$1" && ls "$2""#, "sh", &cmd, &path]).output();',
    'let out = Command::new("sh").args(["-c", "git log \\"$1\\"", "sh", &cmd]).output();',
    'let out = Command::new("sh").arg("-c").arg("echo hi").arg(&cmd).output();',
    'let out = Command::new("/usr/bin/env").args(["sh", "-c", "echo hi", &cmd]).output();',
    'let out = Command::new("env").args(["-C", "/srv", "sh", "-c", "echo hi", &cmd]).output();',
    # For a POSIX shell `/c` and `-Command` are no `-c`, an operand before the
    # `-c` (a script file, written or after `--`) makes the `-c` its `$1`, and
    # `-o` takes the `-c` as its value.
    'let out = Command::new("sh").args(["/c", &cmd]).output();',
    'let out = Command::new("bash").args(["-Command", &cmd]).output();',
    'let out = Command::new("sh").args(["deploy.sh", "-c", &cmd]).output();',
    'let out = Command::new("sh").args(["--", &path, "-c", &cmd]).output();',
    'let out = Command::new("bash").args(["-o", "-c", &cmd]).output();',
    # After PowerShell's `-File` come the script's path and its parameters.
    'let out = Command::new("pwsh").args(["-File", "run.ps1", "-Command", &cmd]).output();',
    'let out = Command::new("powershell").args(["-f", "run.ps1", "-c", &cmd]).output();',
    # A variable's calls are read in source order, and a new command starts over.
    'let mut c = Command::new("sh");\n        c.arg(&cmd);\n        c.arg("-c");',
    'let mut c = Command::new("sh");\n        c.arg("-c").arg("true");\n        let mut c = Command::new("git");\n        c.arg(&cmd);',
    # A program env runs that is not a shell, given no flag.
    'let out = Command::new("env").args(["git", "log", &cmd]).output();',
])
def test_what_a_shell_does_not_run_as_its_script_is_not_reported(tmp_path: Path, body: str) -> None:
    root = _project(tmp_path, "        " + body + "\n")
    assert _found(root) == []


@requires_grammar
@pytest.mark.parametrize(("length", "reported"), [(_rust._SCRIPT_CAP - 1, False), (_rust._SCRIPT_CAP, True)])
def test_a_literal_script_too_long_to_read_whole_may_run_its_operands(
    tmp_path: Path, length: int, reported: bool,
) -> None:
    script = 'git log "$1"; echo '
    script += "x" * (length - len(script))
    body = '        let out = Command::new("sh").args(["-c", r#"' + script + '"#, "sh", &cmd]).output();\n'
    root = _project(tmp_path, body)
    assert len(script) == length
    assert bool(_found(root)) is reported


@requires_grammar
def test_a_command_variable_starts_over_when_it_is_assigned_again(tmp_path: Path) -> None:
    body = (
        '        let mut c = Command::new("git");\n        c.arg("-c");\n        c.arg(&path);\n'
        '        let mut c = Command::new("sh");\n        c.arg("-c");\n        c.arg(&cmd);\n'
    )
    root = _project(tmp_path, body)
    assert _found(root) == [(SHELL_RULE, _BODY_LINE + 5)]


@requires_grammar
def test_older_tool_param_attributes_are_sources(tmp_path: Path) -> None:
    head = (
        "use rmcp::tool;\nuse std::process::Command;\n#[tool(tool_box)]\nimpl Calc {\n"
        '    #[tool(description = "x")]\n'
        "    fn run(&self, #[tool(param)] cmd: String, #[tool(aggr)] Opts { dir }: Opts, ctx: Ctx) -> String {\n"
    )
    body = '        Command::new(&cmd).output();\n        std::fs::remove_dir_all(&dir);\n        Command::new(&ctx).output();\n'
    root = _project(tmp_path, body, head=head)
    line = head.count("\n") + 1
    assert _found(root) == [(SHELL_RULE, line), (PATH_RULE, line + 1)]


@requires_grammar
def test_a_tool_attribute_in_a_file_that_does_not_import_rmcp_is_not_a_handler(tmp_path: Path) -> None:
    head = _HEAD.replace("use rmcp::handler::server::wrapper::Parameters;\nuse rmcp::{tool, tool_router};\n", "use other::tool;\n")
    root = _project(tmp_path, "        Command::new(&cmd).output();\n", head=head)
    assert _found(root) == []


@requires_grammar
def test_a_call_tool_outside_a_server_handler_impl_is_not_a_handler(tmp_path: Path) -> None:
    text = (
        "use rmcp::model::CallToolRequestParams;\nuse std::process::Command;\nimpl Other {\n"
        "    async fn call_tool(&self, request: CallToolRequestParams) {\n"
        '        let p = request.arguments.unwrap_or_default()["p"].as_str().unwrap_or("").to_string();\n'
        "        Command::new(&p).output().await;\n    }\n}\n"
    )
    (tmp_path / "lib.rs").write_text(text)
    assert _found(tmp_path) == []


@requires_grammar
def test_the_scan_says_which_analysis_ran(tmp_path: Path) -> None:
    _project(tmp_path, "        Command::new(&cmd).output();\n")
    result = run_scan(tmp_path)
    assert result.analysis["rust"]["status"] == "data-flow"
    assert result.analysis["rust"]["grammar"].startswith("tree-sitter-rust ")
    assert (result.analysis["rust"]["candidateFiles"], result.analysis["rust"]["analysedFiles"]) == ("1", "1")


def test_without_the_grammar_the_scan_says_patterns_ran(tmp_path: Path, no_grammar: None) -> None:
    _project(tmp_path, "        Command::new(&cmd).output();\n")
    result = run_scan(tmp_path)
    assert result.analysis["rust"] == {"status": "pattern-fallback", "grammar": "", "candidateFiles": "1", "analysedFiles": "0"}


@requires_grammar
def test_a_file_over_the_node_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit.scanners._taint import _clike

    monkeypatch.setattr(_clike, "MAX_NODES", 50)
    _project(tmp_path, "        Command::new(&cmd).output();\n")
    result = run_scan(tmp_path, rules=[SHELL_RULE])
    assert not [f for f in result.findings if f.rule_id == SHELL_RULE]
    assert any(f.rule_id == "AAK-INTERNAL-SCANNER-FAIL" and f.file_path == "src/server.rs" for f in result.findings)


# ---------------------------------------------------------------------------
# The pattern arm, without the grammar
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("line", "rule_id"), [
    ('let out = Command::new(format!("/opt/bin/{}", cmd)).output();', SHELL_RULE),
    ('let out = Command::new(&format!("/opt/bin/{}", cmd)).output();', SHELL_RULE),
    ('let out = std::process::Command :: new ( format!("{}", cmd) ).output();', SHELL_RULE),
    ('let out = tokio::process::Command::new(format!("{}", cmd)).output().await;', SHELL_RULE),
    ('let out = Command::new("sh").arg("-c").arg(format!("ls {}", path)).output();', SHELL_RULE),
    ('let out = Command::new("ls").arg(&format!("--color={}", cmd)).output();', SHELL_RULE),
    ('let rows = query!(&format!("SELECT body FROM notes WHERE title = \'{}\'", title));', SQL_RULE),
    ('let rows = sql!(format!("SELECT body FROM notes WHERE title = \'{}\'", title));', SQL_RULE),
    ('let rows = query_as!(format!("SELECT * FROM notes WHERE title = \'{}\'", title));', SQL_RULE),
    ("let rows = query!(base + title);", SQL_RULE),
    ("let rows = sql!(&base + &title);", SQL_RULE),
])
def test_each_sink_shape_is_reported_on_its_line(tmp_path: Path, line: str, rule_id: str, no_grammar: None) -> None:
    root = _project(tmp_path, f"        {line}\n")
    assert _found(root) == [(rule_id, _BODY_LINE)]


def test_a_finding_carries_the_registry_fields_and_its_line(tmp_path: Path, no_grammar: None) -> None:
    """All but its severity: a pattern finding shows no data flow, so it is HIGH."""
    root = _project(tmp_path, '        let out = Command::new(format!("{}", cmd)).output();\n')
    (finding,), files = scan(root)
    rule = RULES[SHELL_RULE]
    assert rule.severity is Severity.CRITICAL
    assert (finding.severity, finding.category, finding.title) == (Severity.HIGH, rule.category, rule.title)
    assert "Command::new(format!" in finding.evidence
    assert finding.file_path == "src/server.rs" and files == {"src/server.rs"}
    assert f"(line {_BODY_LINE})" in finding.evidence


def test_two_sinks_on_two_lines_are_two_findings(tmp_path: Path, no_grammar: None) -> None:
    body = ('        let a = Command::new(format!("{}", cmd)).output();\n'
            '        let b = query!(&format!("DELETE FROM notes WHERE title = \'{}\'", title));\n')
    assert _found(_project(tmp_path, body)) == [(SHELL_RULE, _BODY_LINE), (SQL_RULE, _BODY_LINE + 1)]


@pytest.mark.parametrize("head", [
    _HEAD,
    "#[tool]\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
    "// built with tool_router\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
    "use rmcp::ServiceExt;\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
    "// implements ServerHandler\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
])
def test_a_file_with_an_rmcp_mark_is_read(tmp_path: Path, head: str, no_grammar: None) -> None:
    root = _project(tmp_path, '        let out = Command::new(format!("{}", cmd)).output();\n', head=head)
    assert [rule for rule, _ in _found(root)] == [SHELL_RULE]


@pytest.mark.parametrize("head", [
    "// An MCP server.\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
    "// mcp\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
    "// TOOL handlers\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
    "use std::process::Command;\nfn step(cmd: &str) -> String {\n",
])
def test_a_file_without_one_is_read_but_not_reported(tmp_path: Path, head: str, no_grammar: None) -> None:
    root = _project(tmp_path, '        let out = Command::new(format!("{}", cmd)).output();\n', head=head)
    findings, files = scan(root)
    assert findings == [] and files == {"src/server.rs"}


@pytest.mark.parametrize("line", [
    'let out = Command::new("ls").arg(path).output();',
    'let out = Command::new("sh").arg("-c").arg(&cmd).output();',
    'let line = format!("ls {}", path);',
    'let rows = query!("SELECT body FROM notes WHERE title = $1", title);',
    'let rows = sqlx::query(&format!("SELECT body FROM notes WHERE title = \'{}\'", title));',
    'let n = conn.execute(&format!("DELETE FROM notes WHERE title = \'{}\'", title), []);',
])
def test_a_line_without_a_matched_shape_is_not_pattern_matched(tmp_path: Path, line: str, no_grammar: None) -> None:
    root = _project(tmp_path, f"        {line}\n")
    assert _found(root) == []


def test_a_command_split_across_lines_is_not_pattern_matched(tmp_path: Path, no_grammar: None) -> None:
    body = '        let out = Command::new(\n            format!("{}", cmd),\n        ).output();\n'
    assert _found(_project(tmp_path, body)) == []


@pytest.mark.parametrize("line", [
    '// Command::new(format!("{}", cmd))',
    '/* .arg(format!("{}", path)) */',
    ' * query!(&format!("SELECT {}", title))',
])
def test_a_commented_line_is_not_pattern_matched(tmp_path: Path, line: str, no_grammar: None) -> None:
    assert _found(_project(tmp_path, f"        {line}\n")) == []


# ---------------------------------------------------------------------------
# No unsafe block is reported, on either arm
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("line", [
    "let pid = unsafe { libc::getpid() };",
    "let first = unsafe{ *ptr };",
    "unsafe { std::ptr::write(ptr, 0) }",
])
@pytest.mark.parametrize("grammar", [True, False], ids=["data-flow", "patterns"])
def test_an_unsafe_block_is_not_reported(
    tmp_path: Path, line: str, grammar: bool, monkeypatch: pytest.MonkeyPatch,
) -> None:
    if grammar and not _taint.available("rust"):
        pytest.skip("the [taint] extra's Rust grammar is not installed")
    if not grammar:
        monkeypatch.setattr(_rust, "parser", lambda lang="rust": None)
    root = _project(tmp_path, f"        {line}\n")
    assert _found(root) == []


def test_unsafe_items_are_not_reported(tmp_path: Path) -> None:
    root = tmp_path
    (root / "src").mkdir()
    (root / "src" / "ffi.rs").write_text(
        "// The tool's FFI layer, for rmcp::ServerHandler.\n"
        "pub unsafe fn raw(p: *const u8) -> u8 { *p }\n"
        "unsafe impl Send for Handle {}\n"
        'pub unsafe extern "C" fn mcp_entry() {}\n'
        "unsafe trait Zeroable {}\n"
    )
    assert _found(root) == []


def test_no_scanner_reports_the_eval_rule_on_rust(tmp_path: Path) -> None:
    body = "".join(f"        let v{i} = unsafe {{ libc::getpid() }};\n" for i in range(5))
    root = _project(tmp_path, body)
    result = run_scan(project_root=root, rules=[EVAL_RULE])
    assert not [f for f in result.findings if f.rule_id == EVAL_RULE]


def test_neither_arm_has_a_rule_for_eval() -> None:
    assert EVAL_RULE not in {rule_id for _pattern, rule_id, _text in rust_pattern_scan._DANGEROUS_SINKS}
    assert EVAL_RULE not in set(_rust.FAMILY.rule_of_bit.values())
    assert set(_rust.FAMILY.rule_of_bit.values()) == {SHELL_RULE, PATH_RULE, HTTP_RULE, SQL_RULE}


# ---------------------------------------------------------------------------
# What is not read at all
# ---------------------------------------------------------------------------


def test_a_vendored_tree_is_skipped(tmp_path: Path) -> None:
    root = _project(tmp_path, '        let out = Command::new(format!("{}", cmd)).output();\n',
                    rel="target/debug/build/server/out/generated.rs")
    assert scan(root) == ([], set())


def test_only_rust_files_are_read(tmp_path: Path) -> None:
    root = _project(tmp_path, '        let out = Command::new(format!("{}", cmd)).output();\n',
                    rel="src/server.rs.txt")
    assert scan(root) == ([], set())


# ---------------------------------------------------------------------------
# The rule text says which Rust each rule reads, and the Rust arm gates
# ---------------------------------------------------------------------------


def test_each_rule_states_what_rust_it_reads() -> None:
    for rule_id in (SHELL_RULE, PATH_RULE, HTTP_RULE, SQL_RULE):
        text = RULES[rule_id].limitations
        assert "The Rust arm reads a `.rs` file only when it holds `#[tool`" in text, rule_id
        assert "`impl ServerHandler`'s `call_tool`" in text, rule_id
    for rule_id in (PATH_RULE, HTTP_RULE):
        assert "Without the grammar no Rust file is read for this rule." in RULES[rule_id].limitations
    assert "No Rust file is read for this rule" in RULES[EVAL_RULE].limitations
    assert "`unsafe` block" in RULES[EVAL_RULE].limitations


def test_the_rust_arm_reports_under_rule_ids_that_gate() -> None:
    """The Rust arm replaces the Rust pattern arm on the same ids, as the
    TypeScript arm did (the X4 precision corpus decides whether that holds)."""
    for rule_id in _rust.FAMILY.rule_of_bit.values():
        assert gates_build(rule_id), rule_id


def test_the_rust_grammar_loads_when_installed() -> None:
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_rust")
    assert _rust.load_parser() is not None, "the installed tree-sitter-rust is built for an ABI this py-tree-sitter cannot load"
    assert _taint.grammar_status()["rust"]["status"] == "data-flow"
