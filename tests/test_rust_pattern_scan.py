"""The Rust dangerous-sink pattern scanner (`scanners/rust_pattern_scan.py`).

It reads, line by line, the `.rs` files that say `mcp` or `tool` as a whole
word, for two sink shapes: `Command::new` or `.arg` given a `format!` string
(AAK-TAINT-001), and a `sql!`, `query!` or `query_as!` macro given a `format!`
string or a concatenation (AAK-TAINT-005). It follows no flow.

It used to report every `unsafe` block in such a file as AAK-TAINT-002,
CRITICAL, "Tool parameter flows to eval/exec". Rust has no eval and an
`unsafe` block says nothing about where a tool's input goes, so that arm is
gone and the eval/exec rule reads no Rust; the tests below keep it gone.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import rust_pattern_scan
from agent_audit_kit.scanners.rust_pattern_scan import scan

SHELL_RULE = "AAK-TAINT-001"
EVAL_RULE = "AAK-TAINT-002"
SQL_RULE = "AAK-TAINT-005"

# A tool method in the shape the rmcp SDK writes it; `#[tool(` is what makes
# the file one the scanner reads.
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


def _project(tmp_path: Path, body: str, rel: str = "src/server.rs", head: str = _HEAD) -> Path:
    target = tmp_path / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(head + body + _TAIL)
    return tmp_path


def _found(root: Path) -> list[tuple[str, int | None]]:
    findings, _files = scan(root)
    return [(f.rule_id, f.line_number) for f in findings]


# ---------------------------------------------------------------------------
# What it reports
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
def test_each_sink_shape_is_reported_on_its_line(tmp_path: Path, line: str, rule_id: str) -> None:
    root = _project(tmp_path, f"        {line}\n")
    assert _found(root) == [(rule_id, _BODY_LINE)]


def test_a_finding_carries_the_registry_fields_and_its_line(tmp_path: Path) -> None:
    root = _project(tmp_path, '        let out = Command::new(format!("{}", cmd)).output();\n')
    (finding,), files = scan(root)
    rule = RULES[SHELL_RULE]
    assert (finding.severity, finding.category, finding.title) == (rule.severity, rule.category, rule.title)
    assert finding.file_path == "src/server.rs" and files == {"src/server.rs"}
    assert f"(line {_BODY_LINE})" in finding.evidence


def test_two_sinks_on_two_lines_are_two_findings(tmp_path: Path) -> None:
    body = ('        let a = Command::new(format!("{}", cmd)).output();\n'
            '        let b = query!(&format!("DELETE FROM notes WHERE title = \'{}\'", title));\n')
    assert _found(_project(tmp_path, body)) == [(SHELL_RULE, _BODY_LINE), (SQL_RULE, _BODY_LINE + 1)]


@pytest.mark.parametrize("head", [
    _HEAD,
    "// An MCP server.\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
    "// mcp\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
    "// TOOL handlers\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
])
def test_a_file_that_says_mcp_or_tool_as_a_word_is_read(tmp_path: Path, head: str) -> None:
    root = _project(tmp_path, '        let out = Command::new(format!("{}", cmd)).output();\n', head=head)
    assert [rule for rule, _ in _found(root)] == [SHELL_RULE]


# ---------------------------------------------------------------------------
# What it does not report
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("line", [
    "let pid = unsafe { libc::getpid() };",
    "let first = unsafe{ *ptr };",
    "unsafe { std::ptr::write(ptr, 0) }",
    "let v = unsafe {",
])
def test_an_unsafe_block_is_not_reported(tmp_path: Path, line: str) -> None:
    root = _project(tmp_path, f"        {line}\n")
    assert _found(root) == []


def test_unsafe_items_are_not_reported(tmp_path: Path) -> None:
    root = tmp_path
    (root / "src").mkdir()
    (root / "src" / "ffi.rs").write_text(
        "// The tool's FFI layer.\n"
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


def test_the_scanner_has_no_rule_for_eval() -> None:
    assert EVAL_RULE not in {rule_id for _pattern, rule_id, _text in rust_pattern_scan._DANGEROUS_SINKS}


@pytest.mark.parametrize("line", [
    'let out = Command::new("ls").arg(path).output();',
    'let out = Command::new("sh").arg("-c").arg(&cmd).output();',
    'let line = format!("ls {}", path);',
    'let rows = query!("SELECT body FROM notes WHERE title = $1", title);',
    'let rows = sqlx::query(&format!("SELECT body FROM notes WHERE title = \'{}\'", title));',
    'let n = conn.execute(&format!("DELETE FROM notes WHERE title = \'{}\'", title), []);',
])
def test_a_line_without_a_matched_shape_is_not_reported(tmp_path: Path, line: str) -> None:
    root = _project(tmp_path, f"        {line}\n")
    assert _found(root) == []


def test_a_command_split_across_lines_is_not_reported(tmp_path: Path) -> None:
    body = '        let out = Command::new(\n            format!("{}", cmd),\n        ).output();\n'
    assert _found(_project(tmp_path, body)) == []


@pytest.mark.parametrize("line", [
    '// Command::new(format!("{}", cmd))',
    '/* .arg(format!("{}", path)) */',
    ' * query!(&format!("SELECT {}", title))',
])
def test_a_commented_line_is_not_reported(tmp_path: Path, line: str) -> None:
    assert _found(_project(tmp_path, f"        {line}\n")) == []


@pytest.mark.parametrize("head", [
    "use rmcp::{tool_router};\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
    "// tools and tooling\nuse std::process::Command;\nfn step(cmd: &str) -> String {\n",
    "use std::process::Command;\nfn step(cmd: &str) -> String {\n",
])
def test_a_file_that_never_says_mcp_or_tool_as_a_word_is_read_but_not_reported(
    tmp_path: Path, head: str,
) -> None:
    root = _project(tmp_path, '        let out = Command::new(format!("{}", cmd)).output();\n', head=head)
    findings, files = scan(root)
    assert findings == [] and files == {"src/server.rs"}


def test_a_vendored_tree_is_skipped(tmp_path: Path) -> None:
    root = _project(tmp_path, '        let out = Command::new(format!("{}", cmd)).output();\n',
                    rel="target/debug/build/server/out/generated.rs")
    assert scan(root) == ([], set())


def test_only_rust_files_are_read(tmp_path: Path) -> None:
    root = _project(tmp_path, '        let out = Command::new(format!("{}", cmd)).output();\n',
                    rel="src/server.rs.txt")
    assert scan(root) == ([], set())


# ---------------------------------------------------------------------------
# The rule text says which Rust each rule reads
# ---------------------------------------------------------------------------


def test_each_rule_states_what_rust_it_reads() -> None:
    for rule_id in (SHELL_RULE, SQL_RULE):
        assert "The Rust arm reads a `.rs` file only when" in RULES[rule_id].limitations, rule_id
    assert "No Rust file is read for this rule" in RULES[EVAL_RULE].limitations
    assert "`unsafe` block" in RULES[EVAL_RULE].limitations
