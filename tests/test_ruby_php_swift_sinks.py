"""Ruby, PHP and Swift tool-handler sinks (`scanners/ruby_php_swift_sinks.py`,
`_taint/_ruby.py`, `_taint/_php.py`, `_taint/_ruby_php_swift_patterns.py`).

Each fixture under `tests/fixtures/taint/<language>/<sdk>/{vulnerable,negative}/`
marks the lines it expects reported in a trailing comment: `expect: <rule>` for
the data-flow arm (Ruby and PHP) or the only arm (Swift), `fallback: <rule>` for
the Ruby and PHP pattern arm without the grammar. A negative directory marks no
`expect:` line; the `fallback:` lines it marks are the pattern arm's known false
positives, which the data-flow arm removes. Each language's README.md cites the
SDK documentation its handler shapes follow.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.gating import HELD, UNMEASURED_CODE_FLOW, gates_build
from agent_audit_kit.scanners import _taint, ruby_php_swift_sinks
from agent_audit_kit.scanners._taint import _php, _ruby

FIXTURES = Path(__file__).parent / "fixtures" / "taint"
SUFFIXES = {"ruby": ".rb", "php": ".php", "swift": ".swift"}
CASES = [
    (lang, sdk.name)
    for lang in SUFFIXES
    for sdk in sorted((FIXTURES / lang).iterdir()) if sdk.is_dir()
]
_MARK_RE = re.compile(r"\b(expect|fallback):\s*((?:AAK-[A-Z0-9-]+[ ,]*)+)")
RULE_IDS = {
    lang: tuple(f"AAK-TAINT-{lang.upper()}-00{n}" for n in range(1, 6)) for lang in SUFFIXES
}

requires_grammars = pytest.mark.skipif(
    not (_taint.available("ruby") and _taint.available("php")),
    reason="the [taint] extra's Ruby and PHP grammars are not installed",
)


def markers(root: Path, suffix: str, kind: str) -> set[tuple[str, str, int]]:
    out = set()
    for path in sorted(root.rglob(f"*{suffix}")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for found_kind, rules in _MARK_RE.findall(line):
                if found_kind == kind:
                    for rule in re.findall(r"AAK-[A-Z0-9-]+", rules):
                        out.add((rule, path.relative_to(root).as_posix(), number))
    return out


def reported(root: Path) -> set[tuple[str, str, int]]:
    findings, _files = ruby_php_swift_sinks.scan(root)
    return {(f.rule_id, f.file_path, f.line_number or 0) for f in findings}


@pytest.fixture
def no_grammar(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_ruby, "parser", lambda lang="ruby": None)
    monkeypatch.setattr(_php, "parser", lambda lang="php": None)


@requires_grammars
@pytest.mark.parametrize(("lang", "sdk"), CASES)
def test_the_first_arm_reports_exactly_the_expected_lines(lang: str, sdk: str) -> None:
    """The data-flow arm for Ruby and PHP; the pattern arm, Swift's only one."""
    for side in ("vulnerable", "negative"):
        root = FIXTURES / lang / sdk / side
        assert reported(root) == markers(root, SUFFIXES[lang], "expect"), f"{lang}/{sdk}/{side}"
    assert markers(FIXTURES / lang / sdk / "vulnerable", SUFFIXES[lang], "expect")
    assert not markers(FIXTURES / lang / sdk / "negative", SUFFIXES[lang], "expect")


@pytest.mark.parametrize(("lang", "sdk"), [case for case in CASES if case[0] != "swift"])
def test_the_pattern_arm_reports_exactly_the_marked_lines(lang: str, sdk: str, no_grammar: None) -> None:
    for side in ("vulnerable", "negative"):
        root = FIXTURES / lang / sdk / side
        assert reported(root) == markers(root, SUFFIXES[lang], "fallback"), f"{lang}/{sdk}/{side}"


def test_swift_is_read_the_same_way_with_or_without_the_extra(no_grammar: None) -> None:
    root = FIXTURES / "swift" / "call-tool-handler" / "vulnerable"
    assert reported(root) == markers(root, ".swift", "expect")


@requires_grammars
def test_data_flow_findings_name_the_handler_and_the_path() -> None:
    findings, _files = ruby_php_swift_sinks.scan(FIXTURES / "ruby" / "mcp-tool-class" / "vulnerable")
    assert findings and all(f.evidence.endswith("[data flow]") for f in findings)
    run = next(f for f in findings if f.rule_id == "AAK-TAINT-RUBY-001" and "backticks" in f.evidence)
    assert 'MCP Ruby SDK MCP::Tool subclass tool "run_command"' in run.evidence
    hop = next(f for f in findings if "inside archive()" in f.evidence)
    assert "path -> name" in hop.evidence and "FileUtils.mv" in hop.evidence
    findings, _files = ruby_php_swift_sinks.scan(FIXTURES / "php" / "laravel-mcp" / "vulnerable")
    sql = next(f for f in findings if f.rule_id == "AAK-TAINT-PHP-005")
    assert "Laravel MCP Tool::handle" in sql.evidence and "$request -> $name" in sql.evidence


def test_pattern_findings_say_which_arm_ran(no_grammar: None) -> None:
    findings, _files = ruby_php_swift_sinks.scan(FIXTURES / "php" / "mcp-tool-attribute" / "vulnerable")
    assert findings and all(f.evidence.endswith(ruby_php_swift_sinks.FALLBACK_TAG) for f in findings)
    findings, _files = ruby_php_swift_sinks.scan(FIXTURES / "swift" / "call-tool-handler" / "vulnerable")
    assert findings and all(f.evidence.endswith(ruby_php_swift_sinks.SWIFT_TAG) for f in findings)


def _scan_text(tmp_path: Path, name: str, text: str) -> list[tuple[str, int]]:
    (tmp_path / name).write_text(text, encoding="utf-8")
    findings, _files = ruby_php_swift_sinks.scan(tmp_path)
    return sorted((f.rule_id, f.line_number or 0) for f in findings)


_RB_HEAD = "class T < MCP::Tool\n  def self.call(name:, server_context:)\n"
_PHP_HEAD = "<?php\nclass T {\n    #[McpTool]\n    public function run(string $name): void {\n"


@requires_grammars
def test_a_heredoc_is_read_where_it_is_opened(tmp_path: Path) -> None:
    text = _RB_HEAD + (
        "    a = <<~ONE\n      ls #{name}\n    ONE\n"
        "    b = <<~TWO\n      ls\n    TWO\n"
        "    system(a)\n    system(b)\n  end\nend\n"
    )
    assert _scan_text(tmp_path, "t.rb", text) == [("AAK-TAINT-RUBY-001", 9)]


@requires_grammars
def test_a_containment_check_guards_only_the_name_it_checks(tmp_path: Path) -> None:
    text = _RB_HEAD + (
        "    full = File.expand_path(name, ROOT)\n"
        "    other = File.join(ROOT, name)\n"
        "    if full.start_with?(ROOT + '/')\n"
        "      File.read(full)\n"
        "      File.read(other)\n"
        "    end\n  end\nend\n"
    )
    assert _scan_text(tmp_path, "t.rb", text) == [("AAK-TAINT-RUBY-003", 7)]


@requires_grammars
def test_php_containment_check_written_in_place(tmp_path: Path) -> None:
    text = _PHP_HEAD + (
        "        if (!str_starts_with(realpath($name), '/srv/')) { throw new \\Exception(); }\n"
        "        unlink($name);\n"
        "        unlink('/tmp/' . $name . '.bak');\n    }\n}\n"
    )
    assert _scan_text(tmp_path, "t.php", text) == [("AAK-TAINT-PHP-003", 7)]


@requires_grammars
def test_a_method_the_file_defines_is_followed_not_taken_for_a_sink(tmp_path: Path) -> None:
    """`self.execute` and `$this->exec` call the file's own methods: followed one
    hop, never reported as the database or shell call they are named like."""
    ruby = _RB_HEAD + (
        "    execute(name)\n  end\n"
        "  def self.execute(value)\n    log(\"running #{value}\")\n  end\nend\n"
    )
    assert _scan_text(tmp_path, "t.rb", ruby) == []
    php = _PHP_HEAD + (
        "        $this->exec(\"ls $name\");\n    }\n"
        "    private function exec(string $line): void { shell_exec($line); }\n}\n"
    )
    assert _scan_text(tmp_path, "t.php", php) == [("AAK-TAINT-PHP-001", 7)]
    # A bare call never reaches a method: `exec(...)` here is PHP's own.
    bare = _PHP_HEAD + "        exec($name);\n    }\n    public function exec(string $l): void {}\n}\n"
    assert _scan_text(tmp_path, "t.php", bare) == [("AAK-TAINT-PHP-001", 5)]


@requires_grammars
def test_php_http_clients_by_declaration(tmp_path: Path) -> None:
    text = (
        "<?php\nuse GuzzleHttp\\Client;\nclass T {\n    private Client $http;\n"
        "    #[McpTool]\n    public function run(string $url, string $key): void {\n"
        "        $this->http->get($url);\n"
        "        $this->cache->get($key);\n"
        "        $client = new Client(['base_uri' => $url]);\n"
        "        Http::withHeaders([])->post($url);\n    }\n}\n"
    )
    assert _scan_text(tmp_path, "t.php", text) == [
        ("AAK-TAINT-PHP-004", 7), ("AAK-TAINT-PHP-004", 9), ("AAK-TAINT-PHP-004", 10),
    ]


@requires_grammars
def test_numeric_php_parameters_and_injected_ones_are_not_sources(tmp_path: Path) -> None:
    text = (
        "<?php\nclass T {\n    #[McpTool]\n"
        "    public function run(int $n, ?float $f, bool $b, RequestContext $context, string $s): void {\n"
        "        system(\"seq $n $f $b {$context->id}\");\n"
        "        system(\"echo $s\");\n    }\n}\n"
    )
    assert _scan_text(tmp_path, "t.php", text) == [("AAK-TAINT-PHP-001", 6)]


@requires_grammars
def test_laravel_handle_takes_only_its_request(tmp_path: Path) -> None:
    text = (
        "<?php\nuse Laravel\\Mcp\\Server\\Tool as McpTool;\n"
        "class T extends McpTool {\n"
        "    public function handle(Request $request, Repo $repo): Response {\n"
        "        shell_exec($repo->command());\n"
        "        shell_exec($request->get('c'));\n    }\n}\n"
    )
    assert _scan_text(tmp_path, "t.php", text) == [("AAK-TAINT-PHP-001", 6)]


@requires_grammars
def test_ruby_fixed_hosts_and_a_lookup_by_constant(tmp_path: Path) -> None:
    text = _RB_HEAD + (
        "    URI.open(\"https://api.example.com/v1/#{name}\")\n"
        "    URI.open(URI.join(\"https://api.example.com/\", name))\n"
        "    URI.open(format(\"https://api.example.com/%s\", name))\n"
        "    URI.open(\"#{name}/v1\")\n"
        "    system(COMMANDS[name])\n"
        "    system(COMMANDS.fetch(name))\n  end\nend\n"
    )
    assert _scan_text(tmp_path, "t.rb", text) == [("AAK-TAINT-RUBY-004", 6)]


@requires_grammars
def test_a_file_over_the_node_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit.scanners._taint import _clike

    monkeypatch.setattr(_clike, "MAX_NODES", 50)
    (tmp_path / "t.rb").write_text(_RB_HEAD + "    system(name)\n" * 20 + "  end\nend\n", encoding="utf-8")
    result = run_scan(tmp_path)
    assert any(f.rule_id == "AAK-INTERNAL-SCANNER-FAIL" and f.file_path == "t.rb" for f in result.findings)
    assert not any(f.rule_id.startswith("AAK-TAINT-RUBY-") for f in result.findings)


def test_every_new_rule_is_registered_held_and_decided() -> None:
    for lang, rule_ids in RULE_IDS.items():
        for rule_id in rule_ids:
            assert rule_id in RULES, rule_id
            assert HELD[rule_id] is UNMEASURED_CODE_FLOW
            assert not gates_build(rule_id)
    assert set(_ruby.FAMILY.rule_of_bit.values()) == set(RULE_IDS["ruby"])
    assert set(_php.FAMILY.rule_of_bit.values()) == set(RULE_IDS["php"])
    assert set(ruby_php_swift_sinks.SWIFT_RULES.values()) == set(RULE_IDS["swift"])


@pytest.mark.parametrize("lang", ["ruby", "php"])
def test_the_grammar_loads_when_installed(lang: str) -> None:
    pytest.importorskip("tree_sitter")
    pytest.importorskip(f"tree_sitter_{lang}")
    assert {"ruby": _ruby, "php": _php}[lang].load_parser() is not None
    assert _taint.grammar_status()[lang]["status"] == "data-flow"


def test_the_taint_extra_names_ruby_and_php_and_no_swift_grammar() -> None:
    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib

    extra = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"]["optional-dependencies"]["taint"]
    assert "tree-sitter-ruby>=0.23.1" in extra, extra
    assert "tree-sitter-php>=0.23.11" in extra, extra
    assert not any("swift" in requirement for requirement in extra), extra
    assert "swift" not in _taint.LANGUAGES


def test_dependency_and_build_directories_are_not_read(tmp_path: Path, no_grammar: None) -> None:
    for folder, name, text in (
        ("vendor", "t.rb", _RB_HEAD + "    system(name)\n  end\nend\n"),
        ("vendor", "t.php", _PHP_HEAD + "        exec($name);\n    }\n}\n"),
        (".build", "main.swift", "server.withMethodHandler(CallTool.self) { params in\n system(params.arguments)\n}\n"),
        ("Pods", "main.swift", "server.withMethodHandler(CallTool.self) { params in\n system(params.arguments)\n}\n"),
    ):
        (tmp_path / folder).mkdir(exist_ok=True)
        (tmp_path / folder / name).write_text(text, encoding="utf-8")
    findings, files = ruby_php_swift_sinks.scan(tmp_path)
    assert findings == [] and files == set()


def test_a_file_without_a_registration_is_not_read(tmp_path: Path) -> None:
    assert _scan_text(tmp_path, "t.rb", "def call(name:)\n  system(name)\nend\n") == []
    assert _scan_text(tmp_path, "t.php", "<?php\nfunction run(string $c) { exec($c); }\n") == []
    assert _scan_text(tmp_path, "t.swift", "func run(_ c: String) { system(c) }\n") == []


@requires_grammars
def test_the_scan_says_which_analysis_ran(tmp_path: Path) -> None:
    (tmp_path / "t.rb").write_text(_RB_HEAD + "    system(name)\n  end\nend\n", encoding="utf-8")
    (tmp_path / "t.php").write_text(_PHP_HEAD + "        exec($name);\n    }\n}\n", encoding="utf-8")
    result = run_scan(tmp_path)
    for lang in ("ruby", "php"):
        assert result.analysis[lang]["status"] == "data-flow"
        assert (result.analysis[lang]["candidateFiles"], result.analysis[lang]["analysedFiles"]) == ("1", "1")
    assert "swift" not in result.analysis
    assert {f.rule_id for f in result.findings} >= {"AAK-TAINT-RUBY-001", "AAK-TAINT-PHP-001"}
