"""The TypeScript and JavaScript data-flow arm of AAK-TAINT-001 to -005.

Where the `taint` extra's grammar is installed, `typescript_pattern_scan` asks
`scanners._taint` first: a file that registers tools in a way the engine
recognises is decided by data flow from the handlers' parameters, and the sink
patterns run only on the files it did not decide. Each framework has a
vulnerable fixture with one sink per rule and a negative one holding the fixed
form of each (`tests/fixtures/taint/ts/<framework>/`). The same fixtures with
the grammar switched off show what the pattern arm reports instead.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import ScanResult, Severity
from agent_audit_kit.output.console import format_results as console_format
from agent_audit_kit.output.json_report import format_results as json_format
from agent_audit_kit.output.sarif import format_results as sarif_format
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import _taint, typescript_pattern_scan
from agent_audit_kit.scanners._helpers import collecting_refusals
from agent_audit_kit.scanners._taint import _core, _ts
from agent_audit_kit.scanners.typescript_pattern_scan import scan

FIXTURES = Path(__file__).parent / "fixtures" / "taint" / "ts"
FRAMEWORKS = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir())
RULE_IDS = ("AAK-TAINT-001", "AAK-TAINT-002", "AAK-TAINT-003", "AAK-TAINT-004", "AAK-TAINT-005")

requires_grammar = pytest.mark.skipif(not _taint.available(), reason="the [taint] extra is not installed")

# The framework each fixture registers its tool through, as the evidence names it.
FRAMEWORK_NAMES = {
    "fastmcp-ts": "FastMCP addTool",
    "genkit": "Genkit defineTool",
    "langchain-js": "LangChain.js tool",
    "langchain-js-dynamic": "LangChain.js DynamicStructuredTool",
    "mastra-pre-v1": "Mastra createTool",
    "mastra-v1": "Mastra createTool",
    "mcp-sdk-lowlevel": "MCP TypeScript SDK setRequestHandler",
    "mcp-sdk-registerTool": "MCP TypeScript SDK registerTool",
    "mcp-sdk-resource-template": "MCP TypeScript SDK registerResource",
    "mcp-sdk-tool": "MCP TypeScript SDK tool",
    "mcp-sdk-tool-js": "MCP TypeScript SDK tool",
    "openai-agents-js": "OpenAI Agents JS tool",
    "vercel-ai": "Vercel AI SDK tool",
}

# What the pattern arm reports on the same fixtures: nothing in a file without an
# MCP server marker, every sink of an MCP server file whether a tool argument
# reaches it or not, and no AAK-TAINT-004 at all.
FALLBACK = {
    "mcp-sdk-registerTool": ({"001", "002", "003", "005"}, {"002", "003"}),
    "mcp-sdk-resource-template": ({"001", "002", "003", "005"}, {"002", "003"}),
    "mcp-sdk-tool": ({"001", "002", "003", "005"}, {"002", "003"}),
    "mcp-sdk-tool-js": ({"001", "003", "005"}, {"003"}),
}

# The SDK's module path is built from two pieces, and the path module is bound
# as `nodePath` below, so this file reads as no MCP server to AAK's own self-scan.
_MCP_HEAD = (
    'import { McpServer } from "@modelcontextprotocol/sdk/server/' + 'mcp.js";\n'
    'import { exec } from "node:child_process";\n'
    'import { z } from "zod";\n'
    'const server = new McpServer({ name: "demo", version: "1.0.0" });\n'
)


@pytest.fixture
def no_grammar(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_ts, "parser", lambda dialect: None)


def _rules(root: Path) -> list[tuple[str, int]]:
    findings, _files = scan(root)
    return sorted((f.rule_id, f.line_number or 0) for f in findings)


def _write(root: Path, name: str, text: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))  # exact bytes: the cap test counts them
    return root


def _handler(
    body: str, params: str = "{ command }", schema: str = "{ command: z.string() }", head: str = "",
) -> str:
    return (
        _MCP_HEAD
        + head
        + f'server.tool("run", {schema}, async ({params}) => {{\n{body}\n  return {{ content: [] }};\n}});\n'
    )


def _at(text: str, body_lines: list[tuple[str, int]]) -> list[tuple[str, int]]:
    """(rule, line within the handler body, from 1) as (rule, line in the file)."""
    first = text.splitlines().index(next(line for line in text.splitlines() if line.startswith('server.tool("run"'))) + 2
    return sorted((rule, first + line - 1) for rule, line in body_lines)


# -- per framework ------------------------------------------------------------


def test_every_framework_has_a_fixture_pair() -> None:
    assert set(FRAMEWORKS) == set(FRAMEWORK_NAMES)
    for framework in FRAMEWORKS:
        assert (FIXTURES / framework / "vulnerable").is_dir()
        assert (FIXTURES / framework / "negative").is_dir()


@requires_grammar
@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_each_vulnerable_handler_reports_one_finding_per_rule(framework: str) -> None:
    findings, _files = scan(FIXTURES / framework / "vulnerable")
    assert sorted(f.rule_id for f in findings) == list(RULE_IDS), framework
    for finding in findings:
        assert finding.evidence.endswith("[data flow]"), finding.evidence
        assert FRAMEWORK_NAMES[framework] in finding.evidence, finding.evidence
        assert finding.severity == RULES[finding.rule_id].severity


@requires_grammar
@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_each_negative_handler_is_clean(framework: str) -> None:
    findings, files = scan(FIXTURES / framework / "negative")
    assert findings == []
    assert files, "the negative fixture must be read, not skipped"


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_without_the_grammar_the_pattern_arm_reports_what_it_did(framework: str, no_grammar: None) -> None:
    vulnerable, negative = FALLBACK.get(framework, (set(), set()))
    for kind, expected in (("vulnerable", vulnerable), ("negative", negative)):
        findings, _files = scan(FIXTURES / framework / kind)
        assert {f.rule_id[-3:] for f in findings} == expected, (framework, kind)
        for finding in findings:
            assert finding.evidence.endswith(typescript_pattern_scan._FALLBACK_TAG), finding.evidence


# -- sources ------------------------------------------------------------------


@requires_grammar
@pytest.mark.parametrize("registration", [
    'server.tool("run", "Run it", async ({ command }) => { exec(command); return { content: [] }; });',
    'server.registerTool("run", { description: "x" }, async ({ command }) => { exec(command); return { content: [] }; });',
])
def test_a_tool_without_an_input_schema_has_no_argument_to_follow(tmp_path: Path, registration: str) -> None:
    """`server.tool(name, handler)`, or `registerTool` whose config declares no
    `inputSchema`: the handler's only parameter is the request context, so a
    name destructured from it is no tool argument. With no handler left to
    analyse, the file is the pattern arm's, as one the engine does not recognise."""
    findings, _files = scan(_write(tmp_path, "server.ts", _MCP_HEAD + registration + "\n"))
    assert [f.evidence.endswith(typescript_pattern_scan._UNRECOGNISED_TAG) for f in findings] == [True]


@requires_grammar
def test_the_low_level_handler_reads_only_the_arguments(tmp_path: Path) -> None:
    text = (
        'import { exec } from "node:child_process";\n'
        "server.setRequestHandler(CallToolRequestSchema, async (request) => {\n"
        "  exec(request.params.name);\n"
        "  const { arguments: args } = request.params;\n"
        "  exec(args.command);\n"
        "  exec(request.params.arguments?.other);\n"
        "});\n"
    )
    assert _rules(_write(tmp_path, "server.ts", text)) == [("AAK-TAINT-001", 5), ("AAK-TAINT-001", 6)]


@requires_grammar
@pytest.mark.parametrize("method", ['"tools/call"', "'tools/call'", "`tools/call`"])
def test_sdk_2s_tools_call_handler_reads_only_the_arguments(tmp_path: Path, method: str) -> None:
    """SDK 2.x names the request by its method string where 1.x named its schema."""
    text = (
        'import { exec } from "node:child_process";\n'
        f"server.setRequestHandler({method}, async (request, ctx) => {{\n"
        "  exec(request.params.name);\n"
        "  const { command } = request.params.arguments;\n"
        "  exec(command);\n"
        "});\n"
    )
    assert _rules(_write(tmp_path, "server.ts", text)) == [("AAK-TAINT-001", 5)]


@requires_grammar
@pytest.mark.parametrize(
    "registration",
    [
        'server.setRequestHandler("tools/list", async (request) => { exec(request.params.arguments.c); });',
        'server.setRequestHandler(`tools/${kind}`, async (request) => { exec(request.params.arguments.c); });',
        'server.setRequestHandler("tools/call", { params: P }, async (request) => { exec(request.params.arguments.c); });',
        'client.setRequestHandler("tools/calls", async (request) => { exec(request.params.arguments.c); });',
    ],
)
def test_another_request_handler_is_no_tool_call_handler(tmp_path: Path, registration: str) -> None:
    """Another method, a method the code builds, and the three-argument form
    (a custom method's schema) register no handler the engine reads, beside a
    tools/call handler that makes the file one the engine decides."""
    text = (
        'import { exec } from "node:child_process";\n'
        'server.setRequestHandler("tools/call", async () => ({ content: [] }));\n' + registration + "\n"
    )
    assert _rules(_write(tmp_path, "server.ts", text)) == []


@requires_grammar
def test_a_handler_named_by_reference_is_read(tmp_path: Path) -> None:
    text = _MCP_HEAD + (
        "async function run({ command }: { command: string }) {\n  exec(command);\n  return { content: [] };\n}\n"
        'server.tool("run", { command: z.string() }, run);\n'
    )
    assert _rules(_write(tmp_path, "server.ts", text)) == [("AAK-TAINT-001", 6)]


@requires_grammar
def test_a_this_method_bound_as_a_handler_is_read(tmp_path: Path) -> None:
    text = _MCP_HEAD + (
        "class Tools {\n"
        "  register() {\n"
        '    server.tool("run", { command: z.string() }, this.run.bind(this));\n'
        "  }\n"
        "  async run(args: { command: string }) {\n"
        "    exec(args.command);\n"
        "    return { content: [] };\n"
        "  }\n"
        "}\n"
    )
    assert _rules(_write(tmp_path, "server.ts", text)) == [("AAK-TAINT-001", 10)]


@requires_grammar
def test_a_closure_inside_the_handler_is_followed(tmp_path: Path) -> None:
    body = (
        "  return new Promise((resolve) => {\n"
        "    exec(command, (error, stdout) => resolve(stdout));\n"
        "  });"
    )
    text = _handler(body)
    assert _rules(_write(tmp_path, "server.ts", text)) == _at(text, [("AAK-TAINT-001", 2)])


@requires_grammar
def test_items_of_a_tainted_array_reach_a_callback(tmp_path: Path) -> None:
    body = "  files.forEach((name) => fs.unlinkSync(name));"
    text = _handler(body, "{ files }", "{ files: z.array(z.string()) }", head='import fs from "node:fs";\n')
    assert _rules(_write(tmp_path, "server.ts", text)) == _at(text, [("AAK-TAINT-003", 1)])


# -- sinks and what clears them -------------------------------------------------


@requires_grammar
@pytest.mark.parametrize(("body", "expected"), [
    ("  exec(String(Number(command)));", []),
    ("  exec(String(command).trim());", [("AAK-TAINT-001", 1)]),
    ("  const fixed = 'ls';\n  exec(fixed);", []),
    # Names are matched by spelling, not by position: a variable that held the
    # argument still counts after it is reassigned (stated in the limitation).
    ("  let line = command;\n  line = 'ls';\n  exec(line);", [("AAK-TAINT-001", 3)]),
    ("  execFile('git', ['log', command]);", []),
    ("  execFile(command, []);", [("AAK-TAINT-001", 1)]),
    # A process call that opts into a shell is AAK-MCP-TOOL-ARG-OSCMD-001's, on
    # that line, under both arms.
    ("  spawn('git', ['log', command], { shell: true });", [("AAK-MCP-TOOL-ARG-OSCMD-001", 1)]),
    # Past that rule's two-line window, the data-flow arm still reads the option.
    ("  spawn('git', ['log', command], {\n    cwd: '/srv',\n    env: {},\n    shell: true,\n  });",
     [("AAK-TAINT-001", 1)]),
    ("  const run = promisify(exec);\n  await run(command);", [("AAK-TAINT-001", 2)]),
    ("  exec(quote([command]));", []),
])
def test_shell_sinks(tmp_path: Path, body: str, expected: list[tuple[str, int]]) -> None:
    head = (
        'import { execFile, spawn } from "node:child_process";\n'
        'import { promisify } from "node:util";\n'
        'import { quote } from "shell-quote";\n'
    )
    text = _handler(body, head=head)
    assert _rules(_write(tmp_path, "server.ts", text)) == _at(text, expected)


_SHELL_SCRIPT_HEAD = (
    'import { execFile, execFileSync, spawn, spawnSync } from "node:child_process";\n'
    'import { execa } from "execa";\n'
    'import { quote } from "shell-quote";\n'
)


@requires_grammar
@pytest.mark.parametrize(("body", "expected"), [
    # A POSIX shell named as the program runs its first operand after `-c`.
    ("  spawnSync('sh', ['-c', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawn('bash', ['-lc', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawnSync('bash', ['-euc', `ls ${command}`]);", [("AAK-TAINT-001", 1)]),
    ("  execFile('/bin/zsh', ['-c', 'ls ' + command]);", [("AAK-TAINT-001", 1)]),
    ("  execFileSync('/usr/local/bin/dash', ['-c', command]);", [("AAK-TAINT-001", 1)]),
    ("  await execa('ksh', ['-c', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawn('C:\\\\Program Files\\\\Git\\\\bin\\\\bash.exe', ['-c', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawn(`sh`, ['-c', command]);", [("AAK-TAINT-001", 1)]),
    # Options before and after the `-c`, and an option's value, are passed over.
    ("  spawn('bash', ['--noprofile', '-o', 'pipefail', '-e', '-c', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawn('sh', ['-c', '-e', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawn('sh', ['-c', '--', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawn('bash', ['--rcfile', command, '-c', 'ls']);", []),
    # The operands after the script are its `$0`, `$1` and on, which it does not parse.
    ("  spawn('sh', ['-c', 'git log \"$1\"', 'sh', command]);", []),
    # No `-c` before the first operand: the shell runs a script file.
    ("  spawn('bash', ['deploy.sh', '-c', command]);", []),
    ("  spawn('bash', ['--', '-c', command]);", []),
    ("  spawn('sh', ['-e', command]);", []),
    # A `-c` given to another program is that program's own option.
    ("  spawn('git', ['-c', command]);", []),
    ("  spawn('shellcheck', ['-c', command]);", []),
    # The script a fixed shell is given, and one cleared by `quote`.
    ("  spawn('sh', ['-c', 'ls', command]);", []),
    ("  spawn('sh', ['-c', 'ls ' + quote([command])]);", []),
    # cmd.exe runs every argument after `/c` or `/k`, PowerShell every argument
    # after `-Command` or `-EncodedCommand`, until `-File` names a script.
    ("  spawn('cmd.exe', ['/d', '/s', '/C', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawn('cmd', ['/c', 'echo', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawn('CMD.EXE', ['/K', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawn('cmd', ['echo', '/c', command]);", []),
    ("  spawn('pwsh', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'Get-Item', command]);",
     [("AAK-TAINT-001", 1)]),
    ("  spawn('powershell.exe', ['-ec', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawn('pwsh', ['-c', command]);", [("AAK-TAINT-001", 1)]),
    ("  spawn('pwsh', ['-File', 'run.ps1', '-Command', command]);", []),
    ("  spawn('pwsh', ['-f', 'run.ps1', '-c', command]);", []),
    # A shell option makes every argument a command already, and the call
    # AAK-MCP-TOOL-ARG-OSCMD-001's: reported once.
    ("  spawn('sh', ['-c', command], { shell: true });", [("AAK-MCP-TOOL-ARG-OSCMD-001", 1)]),
])
def test_the_script_a_shell_is_given(tmp_path: Path, body: str, expected: list[tuple[str, int]]) -> None:
    text = _handler(body, head=_SHELL_SCRIPT_HEAD)
    assert _rules(_write(tmp_path, "server.ts", text)) == _at(text, expected)


@requires_grammar
@pytest.mark.parametrize(("body", "expected"), [
    ("  Bun.spawn(['sh', '-c', command]);", [("AAK-TAINT-001", 1)]),
    ("  Bun.spawnSync({ cmd: ['bash', '-lc', command] });", [("AAK-TAINT-001", 1)]),
    ("  Bun.spawn(['git', '-c', command]);", []),
    ("  Bun.spawn(['sh', '-c', 'ls \"$1\"', 'sh', command]);", []),
])
def test_the_script_a_shell_is_given_through_bun(tmp_path: Path, body: str, expected: list[tuple[str, int]]) -> None:
    text = _handler(body)
    assert _rules(_write(tmp_path, "server.ts", text)) == _at(text, expected)


@requires_grammar
@pytest.mark.parametrize("body", [
    # A shell named through a variable, or started through `env`.
    "  const shell = 'sh';\n  spawn(shell, ['-c', command]);",
    "  spawn(process.env.SHELL ?? 'sh', ['-c', command]);",
    "  spawn('env', ['sh', '-c', command]);",
    # An argument array held in a variable, or a `-c` that is not written as a string.
    "  const argv = ['-c', command];\n  spawn('sh', argv);",
    "  const flag = '-c';\n  spawn('sh', [flag, command]);",
    "  spawn('sh', [...['-c'], command]);",
])
def test_a_shell_script_is_read_only_from_an_array_written_in_the_call(tmp_path: Path, body: str) -> None:
    text = _handler(body, head=_SHELL_SCRIPT_HEAD)
    assert _rules(_write(tmp_path, "server.ts", text)) == []


@requires_grammar
@pytest.mark.parametrize(("body", "expected"), [
    ("  await fetch(command);", [("AAK-TAINT-004", 1)]),
    ("  await fetch(`https://api.example.com/users/${command}`);", []),
    ("  await fetch(`${BASE}/users/${command}`);", []),
    ("  await fetch(`${BASE}?q=${command}`);", []),
    ("  await fetch(`https://${command}/users`);", [("AAK-TAINT-004", 1)]),
    ("  await fetch(`${command}://${BASE}/users`);", [("AAK-TAINT-004", 1)]),
    ("  await fetch('https://api.example.com/users/' + command);", []),
    ("  await fetch('http://' + command + '/x');", [("AAK-TAINT-004", 1)]),
    ("  const url = `https://api.example.com/users/${command}`;\n  await fetch(url);", []),
    ("  await fetch(new URL(command));", [("AAK-TAINT-004", 1)]),
    ("  await axios.get(command);", [("AAK-TAINT-004", 1)]),
    ("  await axios({ url: command, method: 'get' });", [("AAK-TAINT-004", 1)]),
    ("  https.get({ hostname: command, path: '/' });", [("AAK-TAINT-004", 1)]),
])
def test_http_sinks_and_fixed_hosts(tmp_path: Path, body: str, expected: list[tuple[str, int]]) -> None:
    head = 'import axios from "axios";\nimport https from "node:https";\nconst BASE = "https://api.example.com";\n'
    text = _handler(body, head=head)
    assert _rules(_write(tmp_path, "server.ts", text)) == _at(text, expected)


@requires_grammar
@pytest.mark.parametrize(("body", "expected"), [
    ("  await db.query(`SELECT * FROM t WHERE a = '${command}'`);", [("AAK-TAINT-005", 1)]),
    ("  await db.query(\"SELECT * FROM t WHERE a = '\" + command + \"'\");", [("AAK-TAINT-005", 1)]),
    ("  const q = `SELECT * FROM t WHERE a = '${command}'`;\n  await db.execute(q);", [("AAK-TAINT-005", 2)]),
    ("  await db.query(command);", []),
    ("  await db.query('SELECT * FROM t WHERE a = $1', [command]);", []),
    ("  await db.query(sql`SELECT * FROM t WHERE a = ${command}`);", []),
    ("  await prisma.$queryRawUnsafe(command);", [("AAK-TAINT-005", 1)]),
    ("  await sql.unsafe(command);", [("AAK-TAINT-005", 1)]),
])
def test_sql_sinks(tmp_path: Path, body: str, expected: list[tuple[str, int]]) -> None:
    text = _handler(body)
    assert _rules(_write(tmp_path, "server.ts", text)) == _at(text, expected)


@requires_grammar
@pytest.mark.parametrize(("body", "expected"), [
    ("  fs.readFileSync(nodePath.join(ROOT, command));", [("AAK-TAINT-003", 1)]),
    ("  fs.readFileSync(nodePath.join(ROOT, nodePath.basename(command)));", []),
    ("  const full = nodePath.resolve(ROOT, command);\n  if (!full.startsWith(ROOT)) throw new Error('no');\n"
     "  fs.readFileSync(full);", []),
    ("  const full = nodePath.resolve(ROOT, command);\n  if (!isPathWithinAllowedDirectories(full, [ROOT])) throw new Error('no');\n"
     "  fs.readFileSync(full);", []),
    ("  const full = nodePath.resolve(ROOT, command);\n  fs.readFileSync(full);\n"
     "  if (!full.startsWith(ROOT)) throw new Error('no');", [("AAK-TAINT-003", 2)]),
    ("  fs.renameSync('/tmp/a', command);", [("AAK-TAINT-003", 1)]),
    ("  await fsp.readFile(command);", [("AAK-TAINT-003", 1)]),
])
def test_path_sinks_and_containment_checks(tmp_path: Path, body: str, expected: list[tuple[str, int]]) -> None:
    head = (
        'import fs from "node:fs";\nimport { promises as fsp } from "fs";\n'
        'import nodePath from "node:path";\nconst ROOT = "/srv";\n'
    )
    text = _handler(body, head=head)
    assert _rules(_write(tmp_path, "server.ts", text)) == _at(text, expected)


@requires_grammar
@pytest.mark.parametrize("suffix", ["ts", "js", "mjs", "cjs", "tsx", "jsx"])
def test_eval_is_traced_in_every_suffix(tmp_path: Path, suffix: str) -> None:
    text = _MCP_HEAD + 'server.tool("calc", { expr: z.string() }, async ({ expr }) => ({ content: [{ type: "text", text: String(eval(expr)) }] }));\n'
    assert _rules(_write(tmp_path, f"server.{suffix}", text)) == [("AAK-TAINT-002", 5)]


@requires_grammar
def test_a_composed_shell_command_is_reported_once(tmp_path: Path) -> None:
    """AAK-MCP-TOOL-ARG-OSCMD-001 owns a command composed at the call, as it does
    beside the pattern arm: the same line once, under the narrower rule."""
    text = _handler("  exec(`ffmpeg -i ${command}`);")
    assert _rules(_write(tmp_path, "server.ts", text)) == _at(text, [("AAK-MCP-TOOL-ARG-OSCMD-001", 1)])


# -- one hop -------------------------------------------------------------------


@requires_grammar
def test_a_helper_the_file_defines_is_followed_one_hop(tmp_path: Path) -> None:
    text = _MCP_HEAD + (
        "function run(line: string) {\n  exec(line);\n}\n"
        "const echo = (value: string) => value;\n"
        'server.tool("a", { command: z.string() }, async ({ command }) => { run(command); return { content: [] }; });\n'
        'server.tool("b", { command: z.string() }, async ({ command }) => { exec(echo(command)); return { content: [] }; });\n'
    )
    findings, _files = scan(_write(tmp_path, "server.ts", text))
    assert sorted((f.rule_id, f.line_number) for f in findings) == [("AAK-TAINT-001", 6), ("AAK-TAINT-001", 10)]
    hop = next(f for f in findings if f.line_number == 6)
    assert "inside run()" in hop.evidence


@requires_grammar
def test_a_helper_called_with_a_constant_reports_nothing(tmp_path: Path) -> None:
    text = _MCP_HEAD + (
        "function run(line: string) {\n  exec(line);\n}\n"
        'server.tool("a", { command: z.string() }, async ({ command }) => { run("ls"); return { content: [] }; });\n'
    )
    assert _rules(_write(tmp_path, "server.ts", text)) == []


@requires_grammar
@pytest.mark.parametrize(("position", "reported"), [(7, True), (8, False)])
def test_a_helper_is_followed_through_its_first_eight_parameters(tmp_path: Path, position: int, reported: bool) -> None:
    params = ", ".join(f"p{i}: string" for i in range(9))
    args = ", ".join("command" if i == position else '"x"' for i in range(9))
    text = _MCP_HEAD + (
        f"function run({params}) {{\n  exec(p{position});\n}}\n"
        f'server.tool("a", {{ command: z.string() }}, async ({{ command }}) => {{ run({args}); return {{ content: [] }}; }});\n'
    )
    assert _rules(_write(tmp_path, "server.ts", text)) == ([("AAK-TAINT-001", 6)] if reported else [])
    assert _core.MAX_HELPER_PARAMS == 8


def test_the_innermost_handler_sweep_answers_as_a_scan_of_every_handler() -> None:
    """`_innermost` finds the innermost handler holding each sink in one sweep;
    a scan of the whole group per sink, which it replaced, cost handlers times
    sinks. Random nested and sibling handlers, every offset, both answers."""
    import random
    from collections import namedtuple

    Span = namedtuple("Span", "start_byte end_byte")
    rng = random.Random(1250)
    for _ in range(300):
        spans: list[tuple[int, int]] = []

        def nest(start: int, end: int, depth: int) -> None:
            cursor = start
            while cursor < end and depth < 4 and rng.random() < 0.7:
                a = rng.randint(cursor, end - 1)
                b = rng.randint(a + 1, end)
                spans.append((a, b))
                if b - a > 2:
                    nest(a + 1, b, depth + 1)
                cursor = b

        spans.append((0, 60))
        nest(1, 60, 0)
        members = [
            (Span(a, b), 0, None, _core.EntryPoint("generic", "createTool", f"t{i}", i))
            for i, (a, b) in enumerate(spans)
        ]
        offsets = list(range(60))
        found = _ts._innermost(members, offsets)
        for offset in offsets:
            holding = [m for m in members if m[0].start_byte <= offset < m[0].end_byte]
            best = max(holding, key=lambda m: (m[0].start_byte, -m[0].end_byte, -members.index(m)))
            assert found[offset] == best[3], (spans, offset)


# -- caps ------------------------------------------------------------------------


def test_the_caps_are_the_ones_the_limitations_state() -> None:
    assert (_core.MAX_FILE_BYTES, _core.MAX_NODES, _core.MAX_ENTRY_POINTS) == (1_000_000, 2_000_000, 2_000)
    for rule_id in RULE_IDS:
        text = RULES[rule_id].limitations
        for stated in ("1,000,000 bytes", "2,000th registration", "2,000,000 nodes", "first eight", "four times"):
            assert stated in text, (rule_id, stated)


@requires_grammar
@pytest.mark.parametrize(("handlers", "reported"), [(2_000, True), (2_001, False)])
def test_a_handler_past_the_two_thousandth_registration_is_not_analysed(
    tmp_path: Path, handlers: int, reported: bool,
) -> None:
    quiet = 'server.tool("t{i}", {{ a: z.string() }}, async ({{ a }}) => ({{ content: [] }}));\n'
    text = _MCP_HEAD + "".join(quiet.format(i=i) for i in range(handlers - 1))
    text += 'server.tool("last", { command: z.string() }, async ({ command }) => { exec(command); return { content: [] }; });\n'
    findings, _files = scan(_write(tmp_path, "server.ts", text))
    assert bool(findings) is reported


@requires_grammar
@pytest.mark.parametrize(("size", "reported"), [(1_000_000, True), (1_000_001, False)])
def test_a_file_over_a_million_bytes_is_not_read(tmp_path: Path, size: int, reported: bool) -> None:
    text = _handler("  exec(command);")
    text += "//" + "x" * (size - len(text.encode()) - 3) + "\n"
    assert len(text.encode()) == size
    assert bool(_rules(_write(tmp_path, "server.ts", text))) is reported


@requires_grammar
def test_the_node_cap_holds_at_its_edge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    text = _handler("  exec(command);")
    nodes = _ts.parser("typescript").parse(text.encode()).root_node.descendant_count
    monkeypatch.setattr(_ts, "MAX_NODES", nodes)
    assert _rules(_write(tmp_path, "server.ts", text)) == _at(text, [("AAK-TAINT-001", 1)])
    monkeypatch.setattr(_ts, "MAX_NODES", nodes - 1)
    with collecting_refusals() as refused:
        assert _rules(tmp_path) == []
    assert list(refused.values()) == [
        f"TypeScript syntax tree of {nodes:,} nodes, over the data-flow check's {nodes - 1:,}"
    ]


@requires_grammar
def test_a_refused_file_is_reported_as_not_scanned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_ts, "MAX_NODES", 10)
    _write(tmp_path, "server.ts", _handler("  exec(command);"))
    result = run_scan(tmp_path)
    assert [f.file_path for f in result.findings if f.rule_id == "AAK-INTERNAL-SCANNER-FAIL"] == ["server.ts"]
    assert not [f for f in result.findings if f.rule_id.startswith("AAK-TAINT")]


@requires_grammar
def test_helpers_nested_in_helpers_are_refused_not_read_quadratically(tmp_path: Path) -> None:
    """Each helper's graph holds every function written inside it, so helpers
    nested k deep, each called from a handler, would cost k squared; past four
    times the file's tree the file is refused instead."""
    import time

    depth = 1_500
    opening = "".join(f"function f{i}(a: string) {{\n" for i in range(depth))
    closing = "exec(a);\n" + "}\n" * depth
    calls = "".join(f"f{i}(command);\n" for i in range(depth))
    text = _MCP_HEAD + opening + closing
    text += f'server.tool("a", {{ command: z.string() }}, async ({{ command }}) => {{\n{calls}return {{ content: [] }};\n}});\n'
    _write(tmp_path, "server.ts", text)
    started = time.process_time()
    with collecting_refusals() as refused:
        scan(tmp_path)
    assert time.process_time() - started < 5.0
    assert list(refused.values()) == [
        "TypeScript functions nested too deeply for the data-flow check to read each once"
    ]


# -- the grammar -------------------------------------------------------------------


def test_every_taint_grammar_loads_when_installed() -> None:
    """On the 3.9 leg pip resolves py-tree-sitter 0.23.x; an ABI it cannot load
    made the scanner fall back in silence on an install that asked for data flow."""
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_typescript")
    assert _ts.load_parser("typescript") is not None
    assert _ts.load_parser("tsx") is not None
    assert _taint.grammar_status()["typescript"]["status"] == "data-flow"


def test_the_taint_extra_floors_the_grammar_the_engine_reads() -> None:
    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib

    extra = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"]["optional-dependencies"]["taint"]
    assert "tree-sitter-typescript>=0.23" in extra, extra


# -- which arm ran ------------------------------------------------------------------


@requires_grammar
def test_a_file_whose_tools_the_engine_does_not_recognise_is_pattern_matched(tmp_path: Path) -> None:
    text = _MCP_HEAD + "server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [] }));\nexec(cmd);\n"
    findings, _files = scan(_write(tmp_path, "server.ts", text))
    assert [f.rule_id for f in findings] == ["AAK-TAINT-001"]
    assert findings[0].evidence.endswith(typescript_pattern_scan._UNRECOGNISED_TAG)
    assert findings[0].severity is Severity.HIGH


# A pattern finding shows a process started with a value the call does not fix,
# not that a tool's input reaches it, so AAK-TAINT-001 from the pattern arm is
# HIGH; the data-flow arm, which shows it, keeps the rule's CRITICAL. A command
# written out in full is reported by neither arm.
_SHELL_FLOW = '  exec(command);\n  spawnSync("docker", ["info"]);'
_SHELL_HEAD = 'import { spawnSync } from "node:child_process";\n'


@requires_grammar
def test_a_tool_argument_reaching_a_shell_is_critical_by_data_flow(tmp_path: Path) -> None:
    findings, _files = scan(_write(tmp_path, "server.ts", _handler(_SHELL_FLOW, head=_SHELL_HEAD)))
    assert [(f.rule_id, f.severity, f.evidence.endswith("[data flow]")) for f in findings] == [
        ("AAK-TAINT-001", Severity.CRITICAL, True)
    ]
    assert RULES["AAK-TAINT-001"].severity is Severity.CRITICAL


def test_without_the_grammar_the_same_handler_is_a_high_pattern_finding(tmp_path: Path, no_grammar: None) -> None:
    findings, _files = scan(_write(tmp_path, "server.ts", _handler(_SHELL_FLOW, head=_SHELL_HEAD)))
    assert [(f.rule_id, f.severity) for f in findings] == [("AAK-TAINT-001", Severity.HIGH)]
    assert findings[0].evidence.endswith(typescript_pattern_scan._FALLBACK_TAG)


@requires_grammar
def test_the_scan_says_which_analysis_ran(tmp_path: Path) -> None:
    _write(tmp_path, "server.ts", _handler("  exec(command);"))
    _write(tmp_path, "other.ts", _MCP_HEAD + "exec(cmd);\n")
    result = run_scan(tmp_path)
    assert result.analysis["typescript"]["status"] == "data-flow"
    assert result.analysis["typescript"]["grammar"].startswith("tree-sitter-typescript ")
    assert (result.analysis["typescript"]["candidateFiles"], result.analysis["typescript"]["analysedFiles"]) == ("1", "1")
    assert json.loads(json_format(result))["analysis"] == result.analysis
    sarif = json.loads(sarif_format(result, project_root=tmp_path))
    assert sarif["runs"][0]["properties"]["aakAnalysis"] == result.analysis
    assert "AAK-TAINT-* checks matched sink patterns" not in console_format(result)


def test_without_the_grammar_the_console_says_patterns_ran(tmp_path: Path, no_grammar: None) -> None:
    _write(tmp_path, "server.ts", _handler("  exec(command);"))
    result = run_scan(tmp_path)
    assert result.analysis["typescript"] == {
        "status": "pattern-fallback", "grammar": "", "candidateFiles": "1", "analysedFiles": "0",
    }
    assert (
        'NOTE: 1 TypeScript or JavaScript file holds a tool registration; its AAK-TAINT-* checks matched '
        'sink patterns instead of tracing data flow. Install "agent-audit-kit[taint]" to trace it.'
    ) in console_format(result)


def test_no_note_when_nothing_registers_tools(no_grammar: None) -> None:
    result = ScanResult(analysis=_taint.analysis_summary({}))
    assert "AAK-TAINT-* checks" not in console_format(result)
