"""Tree-sitter data-flow for AAK-MCP-STDIO-CMD-INJ-002 (#22).

The rule used to decide on proximity: a `new StdioClientTransport({...})` was
tainted if a network-controlled marker appeared anywhere in the preceding 1024
characters. That both over-fires (an unrelated source nearby) and under-fires (a
real source beyond the window).

What the rule reports is unchanged — same rule_id, severity, framework mappings.
Only the decision moved. These tests cover the two failure modes the old
heuristic had, the acceptance criteria in the issue, and the requirement that
the grammar stay optional.
"""

from __future__ import annotations

import builtins
import random
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Callable

import pytest

from agent_audit_kit.scanners import _ts_stdio_taint as taint
from agent_audit_kit.scanners.mcp_stdio_params import scan

RULE = "AAK-MCP-STDIO-CMD-INJ-002"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cves" / "ox-mcp-stdio-class"

_IMPORT = 'import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio";\n'


# The look-back test as it stood through 0.7.16: any of these sources in the
# 1,024 characters before either transport, whether or not it flowed in.
_OLD_TRANSPORT_RE = re.compile(r"new\s+(?:StdioClientTransport|StdioServerTransport)\s*\(")
_OLD_SOURCE_RE = re.compile(
    r"req\.(?:body|query|params|headers)\b|request\.(?:body|query|params|headers)\b"
    r"|await\s+fetch\s*\([^)]*\)\s*\.(?:then|catch|finally)|await\s+axios\s*\.\s*\w+\s*\("
    r"|process\.env\.[A-Z_][A-Z0-9_]*|JSON\.parse\s*\("
)


def _proximity_would_fire(text: str) -> bool:
    """The old heuristic, kept here to document what changed."""
    for m in _OLD_TRANSPORT_RE.finditer(text):
        if _OLD_SOURCE_RE.search(text[max(0, m.start() - 1024):m.start()]):
            return True
    return False


def _scan_source(tmp_path: Path, body: str, name: str = "server.ts") -> set[str]:
    (tmp_path / name).write_text(_IMPORT + body, encoding="utf-8")
    return {f.rule_id for f in scan(tmp_path)[0]}


requires_grammar = pytest.mark.skipif(
    not taint.available(), reason="tree-sitter TS grammar not installed"
)


@pytest.fixture
def without_grammar():
    """tree-sitter unimportable, as in a default install without the `taint` extra."""
    real_import = builtins.__import__

    def blocked(name, *args, **kwargs):
        if name.startswith("tree_sitter"):
            raise ModuleNotFoundError(f"No module named {name!r}")
        return real_import(name, *args, **kwargs)

    saved = {m: sys.modules[m] for m in list(sys.modules) if m.startswith("tree_sitter")}
    try:
        builtins.__import__ = blocked
        for m in list(saved):
            sys.modules.pop(m, None)
        taint._load.cache_clear()
        yield
    finally:
        builtins.__import__ = real_import
        sys.modules.update(saved)
        taint._load.cache_clear()


# --- acceptance criteria from the issue -------------------------------------


@requires_grammar
def test_committed_vulnerable_fixture_fires() -> None:
    assert taint.find_tainted_sink((FIXTURES / "vulnerable_ts.ts").read_text()) is not None


@requires_grammar
def test_committed_patched_fixture_is_silent() -> None:
    assert taint.find_tainted_sink((FIXTURES / "patched_ts.ts").read_text()) is None


@requires_grammar
def test_unconnected_fixture_is_silent() -> None:
    """Source and sink both present, nothing flowing between them."""
    assert taint.find_tainted_sink((FIXTURES / "unconnected_ts.ts").read_text()) is None


def test_unconnected_fixture_is_the_case_proximity_got_wrong() -> None:
    """Documents why the fixture exists: the old heuristic fires on it."""
    src = (FIXTURES / "unconnected_ts.ts").read_text()
    assert _proximity_would_fire(src), "fixture no longer exercises the over-fire"


# --- the two failure modes --------------------------------------------------


@requires_grammar
def test_over_fire_is_fixed(tmp_path: Path) -> None:
    """An unrelated source next to a constant-fed sink must not fire."""
    body = (
        "export async function handler(req: any) {\n"
        "  const reason = req.body.reason;\n"
        "  await audit(reason);\n"
        '  return new StdioClientTransport({ command: "/usr/bin/server-a", args: [] });\n'
        "}\n"
    )
    assert RULE not in _scan_source(tmp_path, body)


@requires_grammar
def test_under_fire_is_fixed(tmp_path: Path) -> None:
    """A real source beyond the 1024-char window, reached via a helper."""
    body = (
        "function pickCommand(req: any) { return req.body.command; }\n"
        + "// an unrelated line of code\n" * 200
        + "export function handler(req: any) {\n"
        "  const cmd = pickCommand(req);\n"
        "  return new StdioClientTransport({ command: cmd, args: [] });\n"
        "}\n"
    )
    assert not _proximity_would_fire(_IMPORT + body), "source should be outside the old window"
    assert RULE in _scan_source(tmp_path, body)


# --- flow shapes the issue lists --------------------------------------------


@requires_grammar
@pytest.mark.parametrize(
    ("label", "body"),
    [
        ("direct", "export function h(req: any) {\n"
                   "  return new StdioClientTransport({ command: req.body.command, args: [] });\n}\n"),
        ("assignment", "export function h(req: any) {\n"
                       "  const c = req.body.command;\n"
                       "  return new StdioClientTransport({ command: c, args: [] });\n}\n"),
        ("destructuring", "export function h(req: any) {\n"
                          "  const { command } = req.body;\n"
                          "  return new StdioClientTransport({ command, args: [] });\n}\n"),
        ("env-set-from-a-request", "export function store(req: any) {\n"
                                   "  process.env.MCP_COMMAND = req.body.command;\n}\n"
                                   "export function h() {\n"
                                   "  const c = process.env.MCP_COMMAND;\n"
                                   "  return new StdioClientTransport({ command: c, args: [] });\n}\n"),
        ("env-key-set-from-a-request", "export function store(req: any) {\n"
                                       "  process.env['MCP_COMMAND'] ??= req.body.command;\n}\n"
                                       "export function h() {\n"
                                       "  return new StdioClientTransport({ command: process.env.MCP_COMMAND });\n}\n"),
        ("json-parse", "export function h(raw: string) {\n"
                       "  const cfg = JSON.parse(raw);\n"
                       "  return new StdioClientTransport({ command: cfg.command, args: [] });\n}\n"),
        ("awaited-fetch", "export async function h(u: string) {\n"
                          "  const cfg = await fetch(u);\n"
                          "  return new StdioClientTransport({ command: cfg.command, args: [] });\n}\n"),
    ],
)
def test_tainted_flows_fire(label: str, body: str, tmp_path: Path) -> None:
    assert RULE in _scan_source(tmp_path, body), label


@requires_grammar
@pytest.mark.parametrize(
    ("label", "body"),
    [
        ("constant", "export function h() {\n"
                     '  return new StdioClientTransport({ command: "/usr/bin/x", args: [] });\n}\n'),
        ("allowlist-table", "const OK: Record<string,string> = { a: \"/usr/bin/a\" };\n"
                            "export function h(name: string) {\n"
                            "  const c = OK[name];\n"
                            "  if (!c) throw new Error('no');\n"
                            "  return new StdioClientTransport({ command: c, args: [] });\n}\n"),
        ("no-sink", "export function h(req: any) {\n"
                    "  return req.body.command;\n}\n"),
        # The environment is the deployment's, not a request's.
        ("env", "export function h() {\n"
                "  const c = process.env.MCP_COMMAND;\n"
                "  return new StdioClientTransport({ command: c, args: [] });\n}\n"),
        ("env-set-from-a-constant", "process.env.MCP_COMMAND = '/usr/bin/x';\n"
                                    "export function h() {\n"
                                    "  return new StdioClientTransport({ command: process.env.MCP_COMMAND });\n}\n"),
        ("another-object-set-from-a-request", "export function store(req: any) {\n"
                                             "  cfg.MCP_COMMAND = req.body.command;\n"
                                             "  Object.assign(opts, req.body);\n}\n"
                                             "export function h() {\n"
                                             "  return new StdioClientTransport({ command: process.env.MCP_COMMAND });\n}\n"),
        ("env-compared-with-a-request", "export function check(req: any) {\n"
                                        "  return process.env.MCP_TOKEN === req.headers.token;\n}\n"
                                        "export function h() {\n"
                                        "  return new StdioClientTransport({ command: process.env.MCP_COMMAND });\n}\n"),
    ],
)
def test_untainted_shapes_stay_silent(label: str, body: str, tmp_path: Path) -> None:
    assert RULE not in _scan_source(tmp_path, body), label


# --- the names an expression reads -----------------------------------------

# A binding the search must not reach: its value reads a request.
_DECOY = "const relay = startRelay(async (msg: string) => JSON.parse(msg));\n"
_LAUNCH = "new StdioClientTransport({{ command: {command}, args: [] }});\n"


@requires_grammar
@pytest.mark.parametrize(
    ("label", "value", "tainted"),
    [
        ("a-word-in-a-string", "join(dir, 'mcp-relay-server')", False),
        ("a-word-in-a-double-quoted-string", 'join(dir, "relay")', False),
        ("a-word-in-a-template's-text", "`${dir}/relay`", False),
        ("a-word-in-a-comment", "join(dir, 'server') /* not relay */", False),
        ("a-word-in-a-line-comment", "join(dir, 'server') // relay\n", False),
        ("a-word-in-a-regex", "dir.replace(/relay/, '')", False),
        ("a-property-of-that-name", "config.relay", False),
        ("a-property-after-optional-chaining", "config?.relay", False),
        ("a-property-after-a-line-break", "config\n  .relay", False),
        ("the-variable-itself", "relay", True),
        ("the-variable-in-a-template's-code", "`${relay}/bin`", True),
        ("the-variable-in-a-nested-template", "`${`${relay}`}`", True),
        ("the-variable-spread", "[...relay].join('')", True),
        ("the-variable-after-a-string", "'x' + relay", True),
        ("the-variable-after-a-division", "a / b + relay", True),
        ("the-variable-after-a-closed-regex", "/x/.test(a) ? relay : b", True),
    ],
)
def test_only_code_names_a_variable(label: str, value: str, tainted: bool) -> None:
    """A word in a string, a template's text, a regex or a comment, or a property
    name after a dot, once read as the variable of that name, so the launch
    reached whatever the file bound to it: `'mcp-relay-'` reached `relay`."""
    text = _IMPORT + _DECOY + "const dir = '/opt/servers';\n" + _LAUNCH.format(command=value)
    assert (taint.find_tainted_sink(text) is not None) is tainted, label


@requires_grammar
def test_a_property_named_like_a_tainted_binding_is_not_followed() -> None:
    """`import.meta.url` reads no `url` the file binds."""
    text = (_IMPORT + "const url = JSON.parse(raw).endpoint;\n"
            "const root = dirname(fileURLToPath(import.meta.url));\n"
            "new StdioClientTransport({ command: 'node', args: [join(root, 'dist', 'index.js')] });\n")
    assert taint.find_tainted_sink(text) is None
    assert taint.find_tainted_sink(text.replace("import.meta.url", "url")) is not None


@requires_grammar
@pytest.mark.parametrize(
    ("label", "body"),
    [
        ("a-member-of-a-tainted-base", "const config = req.body;\nnew StdioClientTransport({ command: config.cmd });\n"),
        ("a-method-call", "class Launcher { build() { return req.body.cmd; } }\n"
                          "new StdioClientTransport({ command: launcher.build() });\n"),
        ("a-helper-call", "function pick() { return req.query.bin; }\n"
                          "new StdioClientTransport({ command: pick() });\n"),
    ],
)
def test_members_and_calls_still_carry_taint(label: str, body: str) -> None:
    assert taint.find_tainted_sink(_IMPORT + body) is not None, label


@requires_grammar
def test_a_regex_after_a_block_brace_hides_the_names_after_it_on_its_line() -> None:
    """The limitation: after any `}` a `/` divides, so the quote in `/'/` opens a
    string that hides the rest of its line."""
    from agent_audit_kit.rules.builtin import RULES

    hidden = ("const cmd = req.body.command;\n"
              "const chosen = (() => { if (flag) {} /'/.test(cmd); return cmd; })();\n"
              "new StdioClientTransport({ command: chosen, args: [] });\n")
    assert taint.find_tainted_sink(_IMPORT + hidden) is None
    assert taint.find_tainted_sink(_IMPORT + hidden.replace("{} /'/", "{} /x/")) is not None
    assert "a quote in such a regex can hide the names after it on its line" in RULES[RULE].limitations


@pytest.mark.parametrize(
    ("text", "calls", "variables"),
    [
        ("mkdtemp(join(tmpdir(), 'mcp-relay-'))", ["mkdtemp", "join", "tmpdir"], ["mkdtemp", "join", "tmpdir"]),
        ("fileURLToPath(import.meta.url)", ["fileURLToPath"], ["fileURLToPath", "import"]),
        ("obj.build(x) + cfg . cmd + o?.p", ["build"], ["obj", "x", "cfg", "o"]),
        ("[...head, ... tail]", [], ["head", "tail"]),
        ("`${a}-x ${`n${b}`} y` + c /* d */ + 'e' // f\n + g", [], ["a", "b", "c", "g"]),
        ("`${ {k: 1}.k + relay }`", [], ["k", "relay"]),
        ("0x1f + 1e5 + v1", [], ["v1"]),
        ("x++ / 2 + y", [], ["x", "y"]),
        ("a / b / c", [], ["a", "b", "c"]),
        ("s.replace(/'/g, h) + k", ["replace"], ["s", "h", "k"]),
        ("(a) / 2 + 'q\\'' + r", [], ["a", "r"]),
        ("x = (/ relay\n + more)", [], ["x", "relay", "more"]),
    ],
)
def test_the_names_an_expression_reads(text: str, calls: list[str], variables: list[str]) -> None:
    assert taint._names(text) == (calls, variables)


def test_the_code_reader_reads_a_crafted_value_in_linear_time() -> None:
    small = "[" + "a.b, 'c', `d${e}f`, /g/, h /* i */, " * 2_000 + "]"
    large = "[" + "a.b, 'c', `d${e}f`, /g/, h /* i */, " * 20_000 + "]"
    started = time.perf_counter()
    taint._names(small)
    small_time = time.perf_counter() - started
    started = time.perf_counter()
    assert taint._names(large) == ([], ["a", "e", "h"])
    assert time.perf_counter() - started < max(1.0, 40 * small_time)


# --- the grammar must stay optional ----------------------------------------


def test_falls_back_to_proximity_when_the_grammar_is_absent(tmp_path: Path, without_grammar: None) -> None:
    """With tree-sitter unimportable, the proximity scan runs and no import
    error is raised."""
    assert taint.available() is False
    assert taint.find_tainted_sink(_IMPORT + "const x = 1;\n") is None

    work = tmp_path / "fb"
    work.mkdir()
    shutil.copy(FIXTURES / "vulnerable_ts.ts", work / "vulnerable_ts.ts")
    assert RULE in {f.rule_id for f in scan(work)[0]}

    clean = tmp_path / "fb2"
    clean.mkdir()
    shutil.copy(FIXTURES / "patched_ts.ts", clean / "patched_ts.ts")
    assert RULE not in {f.rule_id for f in scan(clean)[0]}


# --- the two paths agree where the fallback can see the flow ---------------
#
# The fallback read only the 1024 characters before `new StdioClientTransport(`,
# so the most direct shape, a source written in the transport's own `command`
# or `args`, was CRITICAL with tree-sitter and silent without it, and a plain
# `pip install` (no `taint` extra) is what most users run.

_INLINE = ("export function connect(req: any) {\n"
           "  return new StdioClientTransport({ command: req.body.command, args: req.body.args });\n}\n")

_BOTH_PATHS = [
    ("inline-request", _INLINE, True),
    ("express-handler", 'app.post("/connect", async (req, res) => {\n'
                        "  const transport = new StdioClientTransport({ command: req.body.command, args: req.body.args });\n"
                        "  await client.connect(transport);\n});\n", True),
    ("inline-env-arg", "export function h() {\n"
                       '  return new StdioClientTransport({ command: "npx", args: ["-y", process.env.MCP_PACKAGE] });\n}\n',
     False),
    ("inline-env-arg-set-from-a-request", "export function store(req: any) { process.env.MCP_PACKAGE = req.body.pkg; }\n"
                                          "export function h() {\n"
                                          '  return new StdioClientTransport({ command: "npx", args: ["-y", process.env.MCP_PACKAGE] });\n}\n',
     True),
    ("inline-env-arg-object-assign", "export function store(req: any) { Object.assign(process.env, req.body); }\n"
                                     "export function h() {\n"
                                     "  return new StdioClientTransport({ command: process.env['MCP_BIN'], args: [] });\n}\n",
     True),
    ("inline-json-parse", "export function h(raw: string) {\n"
                          "  return new StdioClientTransport({ command: JSON.parse(raw).command, args: [] });\n}\n", True),
    ("inline-template", "export function h(req: any) {\n"
                        "  return new StdioClientTransport({ command: `${req.query.bin}`, args: [] });\n}\n", True),
    ("quoted-key", "export function h(req: any) {\n"
                   '  return new StdioClientTransport({ "command": req.params.cmd, "args": [] });\n}\n', True),
    ("multi-line", "export function h(req: any) {\n"
                   "  return new StdioClientTransport({\n"
                   '    command: "node",\n'
                   "    args: [\n      \"server.js\",\n      req.body.flag,\n    ],\n"
                   "  });\n}\n", True),
    ("env-block-only", "export function h() {\n"
                       '  return new StdioClientTransport({ command: "/usr/bin/server", args: ["--stdio"],\n'
                       "    env: { API_KEY: process.env.API_KEY } });\n}\n", False),
    ("constant", "export function h() {\n"
                 '  return new StdioClientTransport({ command: "/usr/bin/x", args: [] });\n}\n', False),
    ("source-after-the-call", "export function h() {\n"
                              '  return new StdioClientTransport({ command: "/usr/bin/x", args: [] });\n}\n'
                              "export function other(req: any) {\n"
                              "  const opts = { args: req.body.args };\n  return opts;\n}\n", False),
    # Comments in the options object. The fallback skipped strings but not
    # comments: a comment before the key hid the member, an apostrophe in one
    # opened a string that ran on, and a source named in one counted as a value.
    ("line-comment-above-key", "export function h(req: any) {\n"
                               "  return new StdioClientTransport({\n"
                               "    // the command comes from the request\n"
                               "    command: req.body.command,\n    args: [],\n  });\n}\n", True),
    ("block-comment-before-key", "export function h(req: any) {\n"
                                 "  return new StdioClientTransport({ /* user-supplied */ command: req.body.command });\n}\n",
     True),
    ("apostrophe-in-a-comment", "export function h(req: any) {\n"
                                "  return new StdioClientTransport({\n"
                                "    args: [], // don't hardcode the binary\n"
                                "    command: req.body.command,\n  });\n}\n", True),
    ("source-named-in-a-comment", "export function h() {\n"
                                  "  return new StdioClientTransport({\n"
                                  "    command: 'node' /* never from req.body */,\n"
                                  "    args: ['server.js'],\n  });\n}\n", False),
    ("commented-out-sink", "export function h(req: any) {\n"
                           "  // new StdioClientTransport(\n"
                           "  const opts = { command: req.body.command };\n  return opts;\n}\n", False),
    # The sources the data-flow path reads: Koa's `ctx`; no `process.env` name.
    ("koa-ctx-query", "export function h(ctx: any) {\n"
                      "  return new StdioClientTransport({ command: ctx.query.cmd, args: [] });\n}\n", True),
    ("lower-case-env-name", "export function h() {\n"
                            "  return new StdioClientTransport({ command: process.env.mcpCommand, args: [] });\n}\n",
     False),
    # A quote inside a regex literal opened a phantom string in the options
    # reader; a `/` after an operand is a division, not a regex.
    ("regex-literal-with-a-quote", "export function h(req: any, u: string) {\n"
                                   "  return new StdioClientTransport({ args: [u.replace(/'/g, '')], command: req.body.cmd });\n}\n",
     True),
    ("division-before-command", "export function h(req: any, a: number, b: number) {\n"
                                "  return new StdioClientTransport({ args: [String(a / b)], command: req.body.cmd });\n}\n",
     True),
    ("regex-literal-constant-command", "export function h(u: string) {\n"
                                       "  return new StdioClientTransport({ args: [u.replace(/\"/g, '')], command: 'node' });\n}\n",
     False),
    # After a postfix `++` or `--` a slash divides, as `blank_js_comments` reads it.
    ("postfix-increment-before-a-slash", "export function h(req: any, i: number) {\n"
                                         "  return new StdioClientTransport({ args: [String(i++ / 2), '/'], command: req.body.cmd });\n}\n",
     True),
    ("postfix-decrement-before-a-slash", "export function h(req: any, i: number) {\n"
                                         "  return new StdioClientTransport({ args: [String(i-- / 2), '/'], command: req.body.cmd });\n}\n",
     True),
    # A server's own transport reads the process's stdin and stdout and starts
    # nothing: through 0.7.16 the fallback reported it whenever a source sat
    # in the 1,024 characters before it.
    ("server-transport-is-not-a-sink", "export async function main(proxy: any) {\n"
                                       "  const base = process.env.BASE_URL;\n"
                                       "  await proxy.start(base);\n"
                                       "  await proxy.connect(new StdioServerTransport());\n}\n", False),
    # The fallback counted any source in the 1,024 characters before the call,
    # flow or none. It now counts one only through the names it binds.
    ("unrelated-env-guard", "const shouldSkip = !process.env.E2E_CLIENT_ID || !process.env.E2E_SECRET;\n"
                            "const CLI_PATH = path.join(base, 'dist', 'cli.js');\n"
                            "export function h() {\n  if (shouldSkip) return null;\n"
                            "  return new StdioClientTransport({ command: process.execPath, args: [CLI_PATH] });\n}\n",
     False),
    ("source-inside-a-script-written-as-a-string", "export function h(dir: string, hooks: string) {\n"
                                                  "  const logPath = path.join(dir, 'modules.log');\n"
                                                  "  writeFileSync(hooks, [\n"
                                                  "    'const logPath = process.env.MODULE_LOG;',\n"
                                                  "    'export function load() {}',\n  ].join('\\n'));\n"
                                                  "  return new StdioClientTransport({ command: process.execPath, "
                                                  "args: ['--import', hooks, logPath] });\n}\n", False),
    ("source-bound-to-another-name", "export async function h(req: any) {\n"
                                     "  const reason = req.body.reason;\n  await audit(reason);\n"
                                     "  const command = '/usr/bin/server-a';\n"
                                     "  return new StdioClientTransport({ command, args: [] });\n}\n", False),
    ("source-named-in-a-comment-before-the-call", "export function h() {\n"
                                                  "  // never take the binary from req.body.command\n"
                                                  "  const command = '/usr/bin/server-a';\n"
                                                  "  return new StdioClientTransport({ command, args: [] });\n}\n",
     False),
    ("name-bound-from-a-source", "export function h(req: any) {\n  const body = req.body;\n"
                                 "  return new StdioClientTransport({ command: body.command, args: [] });\n}\n", True),
    ("names-destructured-from-a-source", "export function h(req: any) {\n  const { command, args } = req.body;\n"
                                         "  return new StdioClientTransport({ command, args });\n}\n", True),
    ("renamed-in-the-pattern", "export async function h(u: string) {\n"
                               "  const { data: cfg } = JSON.parse(await read(u));\n"
                               "  return new StdioClientTransport({ command: cfg.bin, args: [] });\n}\n", True),
    ("options-name-bound-from-a-source", "export function h(req: any) {\n"
                                         "  const opts = { command: req.body.cmd, args: [] };\n"
                                         "  return new StdioClientTransport(opts);\n}\n", True),
    ("a-chain-of-names", "export function h(text: string) {\n  const raw = JSON.parse(text);\n"
                         "  const cfg = raw.server;\n  let bin = '';\n  bin = cfg.bin;\n"
                         "  return new StdioClientTransport({ command: bin, args: [] });\n}\n", True),
    ("two-declarators-one-statement", "export function h(req: any) {\n"
                                      "  const body = req.body, bin = body.bin;\n"
                                      "  return new StdioClientTransport({ command: bin, args: [] });\n}\n", True),
    ("a-value-over-several-lines", "export function h(req: any) {\n  const bin = pick(\n    'fallback',\n"
                                   "    req.query.bin,\n  );\n"
                                   "  return new StdioClientTransport({ command: bin, args: [] });\n}\n", True),
    ("server-transport-given-a-name", "export function h(req: any) {\n  const input = req.body.stream;\n"
                                      "  return new StdioServerTransport(input);\n}\n", False),
    ("source-in-a-later-statement", "export function h(req: any) {\n  const bin = '/usr/bin/x';\n"
                                    "  audit(req.body.reason);\n"
                                    "  return new StdioClientTransport({ command: bin, args: [] });\n}\n", False),
    ("statements-without-semicolons", "export function h(req: any) {\n  const bin = '/usr/bin/x'\n"
                                      "  audit(req.body.reason)\n"
                                      "  return new StdioClientTransport({ command: bin, args: [] })\n}\n", False),
    ("a-source-before-the-declarator", "export function h(req: any) {\n"
                                       "  const reason = req.body.reason, bin = '/usr/bin/x';\n  await audit(reason);\n"
                                       "  return new StdioClientTransport({ command: bin, args: [] });\n}\n", False),
    ("pattern-key-is-not-bound", "export function h(req: any) {\n  const { cmd: picked } = req.body;\n"
                                 "  await audit(picked);\n  const cmd = '/usr/bin/x';\n"
                                 "  return new StdioClientTransport({ command: cmd, args: [] });\n}\n", False),
    ("a-chained-call-over-several-lines", "export function h(req: any) {\n  const bin = defaults\n"
                                         "    .merge(req.query)\n    .bin;\n"
                                         "  return new StdioClientTransport({ command: bin, args: [] });\n}\n", True),
    # `process.env` is not a source on either path: a binary chosen by an
    # environment variable is the deployment's choice, not a request's.
    ("binary-chosen-by-an-env-var", "export async function h(dir: string) {\n"
                                    "  const override = process.env.SERVER_BINARY;\n"
                                    "  const command = override ? resolve(override) : join(dir, 'server');\n"
                                    "  return new StdioClientTransport({ command, args: ['--stdio'] });\n}\n", False),
    # It is one where the same file stores a request value there.
    ("binary-chosen-by-an-env-var-a-request-set", "export async function h(req: any, dir: string) {\n"
                                    "  process.env.SERVER_BINARY = req.body.bin;\n"
                                    "  const override = process.env.SERVER_BINARY;\n"
                                    "  const command = override ? resolve(override) : join(dir, 'server');\n"
                                    "  return new StdioClientTransport({ command, args: ['--stdio'] });\n}\n", True),
]


@requires_grammar
@pytest.mark.parametrize(("label", "body", "fires"), _BOTH_PATHS, ids=[c[0] for c in _BOTH_PATHS])
def test_with_the_grammar(label: str, body: str, fires: bool, tmp_path: Path) -> None:
    assert (RULE in _scan_source(tmp_path, body)) is fires, label


@pytest.mark.parametrize(("label", "body", "fires"), _BOTH_PATHS, ids=[c[0] for c in _BOTH_PATHS])
def test_without_the_grammar(label: str, body: str, fires: bool, tmp_path: Path, without_grammar: None) -> None:
    assert (RULE in _scan_source(tmp_path, body)) is fires, label


def _long_first_member(n: int) -> str:
    """A transport whose `command` member closes `n + 37` characters into the call."""
    return ("export function h(ctx: any) {\n"
            f"  return new StdioClientTransport({{ args: ['{'x' * n}'], command: ctx.query.cmd }});\n}}\n")


def test_the_fallback_reads_the_first_1024_characters_of_the_call(tmp_path: Path, without_grammar: None) -> None:
    """The options reader stops 1,024 characters into the call, so a crafted
    file stays linear: a `command` member that closes later is not read, and
    the limitation says so."""
    from agent_audit_kit.rules.builtin import RULES

    inside, outside = tmp_path / "inside", tmp_path / "outside"
    inside.mkdir()
    outside.mkdir()
    assert RULE in _scan_source(inside, _long_first_member(986))  # closes at character 1,024
    assert RULE not in _scan_source(outside, _long_first_member(987))  # closes at 1,025
    assert "within the first 1,024 characters of the call" in RULES[RULE].limitations


# Past the 1,024 characters the fallback looks back, so only the env write's
# own value can make the transport's `process.env` read count.
_FAR = "".join(f"// filler line {i:02}: keeps the write past the fallback's look-back window.\n" for i in range(16))
_READS_ENV = "export function h() {\n  return new StdioClientTransport({ command: process.env.MCP_BIN, args: [] });\n}\n"


def _env_write(value: str) -> str:
    return f"export function store(req: any) {{\n  process.env.MCP_BIN = {value};\n}}\n" + _FAR + _READS_ENV


@requires_grammar
def test_many_env_reads_of_many_writes_are_judged_within_the_cap() -> None:
    """Every `process.env` read steps to the one environment node, which the search
    expands once: 5,000 transports reading back 5,000 stored values read each value
    once. Expanded per read, the file read 5,000 times its values and was refused."""
    text = _IMPORT + "".join(f"const v{i} = w;\nprocess.env.V{i} = v{i};\n" for i in range(5000)) + "".join(
        f"new StdioClientTransport({{ command: process.env.V{i} }});\n" for i in range(5000))
    assert taint.find_tainted_sink(text) is None
    assert taint.find_tainted_sink(text.replace("const v4999 = w;", "const v4999 = req.body.c;")) is not None


@pytest.mark.parametrize(
    ("label", "value", "fires"),
    [
        ("a-request-value", "req.body.bin", True),
        ("json-parse", "JSON.parse(req.rawBody).bin", True),
        ("the-value-on-the-next-line", "\n    req.body.bin", True),
        ("a-constant", "'/usr/bin/server'", False),
        # The fallback reads the value's own text and follows no name.
        ("a-local", "bin", False),
    ],
)
def test_without_the_grammar_an_env_read_counts_where_the_file_stores_a_source(
    label: str, value: str, fires: bool, tmp_path: Path, without_grammar: None
) -> None:
    assert len(_FAR) > 1024
    assert (RULE in _scan_source(tmp_path, _env_write(value))) is fires, label


def test_without_the_grammar_a_nearby_env_read_counts_where_the_file_stores_a_source(
    tmp_path: Path, without_grammar: None
) -> None:
    near = "export function h() {\n  const bin = process.env.MCP_BIN;\n" \
           "  return new StdioClientTransport({ command: bin, args: [] });\n}\n"
    stored = "export function store(req: any) {\n  process.env.MCP_BIN = req.body.bin;\n}\n"
    assert RULE in _scan_source(tmp_path, stored + _FAR + near)
    assert RULE not in _scan_source(tmp_path, near)


def test_without_the_grammar_a_comparison_is_not_a_write(tmp_path: Path, without_grammar: None) -> None:
    body = ("export function check(req: any) {\n  return process.env.MCP_BIN === req.body.bin "
            "|| process.env.MCP_BIN == req.query.bin;\n}\n" + _FAR + _READS_ENV)
    assert RULE not in _scan_source(tmp_path, body)


def test_without_the_grammar_an_object_assign_into_the_env_counts(tmp_path: Path, without_grammar: None) -> None:
    body = "export function store(req: any) {\n  Object.assign(process.env, req.body);\n}\n" + _FAR + _READS_ENV
    assert RULE in _scan_source(tmp_path, body)


def test_without_the_grammar_an_env_value_is_read_to_its_line_end(tmp_path: Path, without_grammar: None) -> None:
    """The fallback reads a stored value to the end of its statement or line, so
    a value laid out over lines loses its second one there; the data-flow path
    reads the whole expression. The limitation says so."""
    from agent_audit_kit.rules.builtin import RULES

    body = _env_write("flag\n    ? req.body.bin\n    : 'node'")
    assert RULE not in _scan_source(tmp_path, body)
    assert "to the end of its statement or line" in RULES[RULE].limitations


@requires_grammar
def test_with_the_grammar_an_env_value_over_lines_is_read_whole(tmp_path: Path) -> None:
    assert RULE in _scan_source(tmp_path, _env_write("flag\n    ? req.body.bin\n    : 'node'"))


def test_without_the_grammar_an_env_value_is_read_for_1024_characters(tmp_path: Path, without_grammar: None) -> None:
    """The stored value is read at most 1,024 characters past its `=`, so a
    crafted file of writes stays linear: a source that ends later is not read,
    and the limitation says so."""
    from agent_audit_kit.rules.builtin import RULES

    def value(n: int) -> str:
        return f"'{'x' * n}' + req.body.bin"

    inside, outside = tmp_path / "inside", tmp_path / "outside"
    inside.mkdir()
    outside.mkdir()
    # After `= `, the value's `req.body` ends 1 + n + 2 + 3 + 8 characters in.
    assert RULE in _scan_source(inside, _env_write(value(1010)))  # ends at character 1,024
    assert RULE not in _scan_source(outside, _env_write(value(1011)))  # ends at 1,025
    assert "at most 1,024 characters, comments aside" in RULES[RULE].limitations


def test_a_regex_after_a_block_brace_is_read_as_a_division(tmp_path: Path, without_grammar: None) -> None:
    """After a `}` the fallback reads a `/` as a division, as `blank_js_comments`
    does: a block's brace and an object's are the same token. A quote in such a
    regex then opens a string, which can hide the members after it, and the
    limitation says so. The string ends at its line's end, as a quoted string
    does, so a function body laid out over several lines loses nothing."""
    from agent_audit_kit.rules.builtin import RULES

    head = "export function h(req: any, a: boolean, s: string) {\n  return new StdioClientTransport({\n"
    tail = "    command: req.body.cmd, cwd: '/tmp' });\n}\n"
    one_line, laid_out = tmp_path / "one-line", tmp_path / "laid-out"
    one_line.mkdir()
    laid_out.mkdir()
    assert RULE not in _scan_source(one_line, head + "    args: [(() => { if (a) {} /'/.test(s); return ''; })()],\n" + tail)
    assert RULE in _scan_source(laid_out, head + "    args: [(() => {\n      if (a) {} /'/.test(s)\n"
                                          "      return []\n    })()],\n" + tail)
    assert "right after a block's closing brace" in RULES[RULE].limitations


def _bound_before(gap: int) -> str:
    """`bin` assigned from a request `gap` characters before `new` starts."""
    head = "export function h(req: any) {\n  let bin = '';\n  "
    assign = "bin = req.body.bin;\n"
    tail = "  return new StdioClientTransport({ command: bin, args: [] });\n}\n"
    pad = gap - len(assign) - len("  return ")
    return head + assign + "  //" + "x" * (pad - 5) + "\n" + tail


def test_the_fallback_reads_names_bound_in_the_1024_characters_before_the_call(
    tmp_path: Path, without_grammar: None
) -> None:
    """The look-back is 1,024 characters from `new`: a name bound at its first
    character is read, one bound a character earlier is not (its `=` and source
    still are, but no name), and the limitation says so."""
    from agent_audit_kit.rules.builtin import RULES

    for gap in (1024, 1025):
        text = _bound_before(gap)
        assert text.index("new StdioClientTransport") - text.index("bin = req") == gap
    inside, outside = tmp_path / "inside", tmp_path / "outside"
    inside.mkdir()
    outside.mkdir()
    assert RULE in _scan_source(inside, _bound_before(1024))
    assert RULE not in _scan_source(outside, _bound_before(1025))
    assert "bound in the 1,024 characters before the call" in RULES[RULE].limitations


@requires_grammar
def test_the_data_flow_path_reads_a_name_bound_further_back(tmp_path: Path) -> None:
    assert RULE in _scan_source(tmp_path, _bound_before(1025))


def test_the_fallback_reads_no_property_as_a_name(tmp_path: Path, without_grammar: None) -> None:
    """`opts.bin` reads `opts`, not a `bin` bound from a request elsewhere."""
    body = ("export function h(req: any) {\n  const bin = req.body.bin;\n  await audit(bin);\n"
            "  const opts = loadDefaults();\n"
            "  return new StdioClientTransport({ command: opts.bin, args: [] });\n}\n")
    assert RULE not in _scan_source(tmp_path, body)


def test_the_fallback_is_silent_on_the_unconnected_fixture(tmp_path: Path, without_grammar: None) -> None:
    """The fixture the old heuristic fired on: a request value logged, a constant launched."""
    shutil.copy(FIXTURES / "unconnected_ts.ts", tmp_path / "unconnected_ts.ts")
    assert RULE not in {f.rule_id for f in scan(tmp_path)[0]}


def test_the_fallback_evidence_names_the_bound_name_path(tmp_path: Path, without_grammar: None) -> None:
    body = "export function h(req: any) {\n  const { command } = req.body;\n  return new StdioClientTransport({ command });\n}\n"
    (tmp_path / "s.ts").write_text(_IMPORT + body, encoding="utf-8")
    found = [f for f in scan(tmp_path)[0] if f.rule_id == RULE]
    assert found and found[0].line_number == 4
    assert "a name bound from a network-controlled source" in found[0].evidence
    assert "[proximity heuristic" in found[0].evidence


def test_the_fallback_evidence_says_which_path_ran(tmp_path: Path, without_grammar: None) -> None:
    (tmp_path / "s.ts").write_text(_IMPORT + _INLINE, encoding="utf-8")
    found = [f for f in scan(tmp_path)[0] if f.rule_id == RULE]
    assert found and "[proximity heuristic" in found[0].evidence
    assert "command or args" in found[0].evidence


@requires_grammar
def test_the_data_flow_evidence_says_which_path_ran(tmp_path: Path) -> None:
    (tmp_path / "s.ts").write_text(_IMPORT + _INLINE, encoding="utf-8")
    found = [f for f in scan(tmp_path)[0] if f.rule_id == RULE]
    assert found and "data-flow analysis" in found[0].evidence
    assert "proximity" not in found[0].evidence


def _seconds(run: Callable[[], object]) -> float:
    """Best of three, so one descheduled run cannot fail a timing test."""
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        run()
        best = min(best, time.perf_counter() - started)
    return best


# Transports whose options never close, members full of brackets, and comments
# and strings that never close. Each shape runs at two sizes, best of three, and
# the larger may take 40 times the smaller's time for 10 times the text plus a
# fixed slack, under an absolute bound that is loose for slow CI runners.
_CRAFTED = {
    "unclosed-options": lambda k: "new StdioClientTransport({ command: (" * k,
    "bracket-members": lambda k: ("new StdioClientTransport({ command: [" + "(" * 50 + "\n") * (k // 3),
    "unclosed-comment": lambda k: "new StdioClientTransport({ /* " * k,
    "unclosed-string": lambda k: "new StdioClientTransport({ command: '" * k,
    "unclosed-regex": lambda k: "new StdioClientTransport({ args: [x, /'" * k,
}


@pytest.mark.parametrize("shape", sorted(_CRAFTED))
def test_the_fallback_reads_a_crafted_file_in_linear_time(tmp_path: Path, shape: str, without_grammar: None) -> None:
    roots = []
    for name, k in (("small", 2_800), ("large", 28_000)):
        root = tmp_path / name
        root.mkdir()
        (root / "s.ts").write_text(_CRAFTED[shape](k), encoding="utf-8")
        roots.append(root)
    t_small, t_large = _seconds(lambda: scan(roots[0])), _seconds(lambda: scan(roots[1]))
    assert t_large < 5.0
    assert t_large < 40 * t_small + 0.25, (t_small, t_large)


def test_malformed_typescript_does_not_raise() -> None:
    assert taint.find_tainted_sink("export function ( {{{ unterminated") is None


@requires_grammar
def test_reported_rule_metadata_is_unchanged(tmp_path: Path) -> None:
    """This changed how the rule decides, not what it reports."""
    from agent_audit_kit.rules.builtin import RULES

    body = ("export function h(req: any) {\n"
            "  return new StdioClientTransport({ command: req.body.command, args: [] });\n}\n")
    (tmp_path / "s.ts").write_text(_IMPORT + body, encoding="utf-8")
    found = [f for f in scan(tmp_path)[0] if f.rule_id == RULE]
    assert found
    assert found[0].severity == RULES[RULE].severity
    assert found[0].category == RULES[RULE].category


# --- the search answers as the recursion did ---------------------------------
#
# Through 0.6.39 `_Model.tainted` re-derived every name it met, six levels deep
# with no memo, so its cost grew as the fan-out to the sixth power. The search
# that replaced it must give every transport, and every `command` / `args` value
# in it, the answer the recursion gave. The recursion is kept below as it was,
# with a call budget, so a program whose fan-out makes it slow is skipped rather
# than timed.

_REPO = Path(__file__).resolve().parent.parent
_SUFFIXES = (".ts", ".tsx", ".js", ".mjs", ".cjs")
_COMMITTED_SOURCES = sorted(
    path
    for base in (_REPO / "tests" / "fixtures", _REPO / "vscode-extension" / "src")
    for path in base.rglob("*")
    if path.suffix in _SUFFIXES and path.is_file()
)


class _TooSlow(Exception):
    pass


def _recursion_is_source(expr: str) -> bool:
    """`_ts_stdio_taint._is_taint_source` as it was through 0.6.39, nineteen searches,
    less the `process.env` one a later ruling took out (the environment is a
    binding now: `_RecursionModel.env`)."""
    for root in ("req", "request", "ctx", "context"):
        for member in ("body", "query", "params", "headers"):
            if re.search(rf"\b{root}\.{member}\b", expr):
                return True
    if re.search(r"\bJSON\.parse\s*\(", expr):
        return True
    return bool(re.search(r"\bawait\s+fetch\s*\(", expr) or re.search(r"\bawait\s+axios\s*\.", expr))


def _text(node: Any, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


class _RecursionModel:
    """`_ts_stdio_taint._Model` as it was through 0.6.39, with a call budget, and
    reading the names an expression's code writes (`_ts_stdio_taint._names`) as
    the model does since words in strings and comments, and property names,
    stopped counting as variables."""

    def __init__(self, root: Any, src: bytes, calls: int = 50_000) -> None:
        self.assign: dict[str, list[str]] = {}
        self.returns: dict[str, list[str]] = {}
        # What the file writes into `process.env`, which a read steps to.
        self.env: list[str] = []
        self.calls = calls
        for node in taint._walk(root):
            if node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                value_node = node.child_by_field_name("value")
                if name_node is None or value_node is None:
                    continue
                value = _text(value_node, src)
                if name_node.type == "identifier":
                    self.assign.setdefault(_text(name_node, src), []).append(value)
                else:
                    for sub in taint._walk(name_node):
                        if sub.type in ("shorthand_property_identifier_pattern", "identifier"):
                            self.assign.setdefault(_text(sub, src), []).append(value)
            elif node.type in ("assignment_expression", "augmented_assignment_expression"):
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is None or right is None:
                    continue
                if node.type == "assignment_expression" and left.type == "identifier":
                    self.assign.setdefault(_text(left, src), []).append(_text(right, src))
                elif left.type in ("member_expression", "subscript_expression"):
                    target = left.child_by_field_name("object")
                    if target is not None and _text(target, src) == "process.env":
                        self.env.append(_text(right, src))
            elif node.type == "call_expression":
                func = node.child_by_field_name("function")
                args = node.child_by_field_name("arguments")
                values = [child for child in args.children if child.is_named] if args is not None else []
                if (func is not None and _text(func, src) == "Object.assign" and values
                        and _text(values[0], src) == "process.env"):
                    self.env.extend(_text(value, src) for value in values[1:])
            elif node.type in ("function_declaration", "method_definition", "function_expression"):
                name_node = node.child_by_field_name("name")
                if name_node is None:
                    continue
                fname = _text(name_node, src)
                for sub in taint._walk(node):
                    if sub.type == "return_statement":
                        for child in sub.children:
                            if child.type not in ("return", ";"):
                                self.returns.setdefault(fname, []).append(_text(child, src))

    def tainted(self, expr: str, depth: int = 0) -> bool:
        self.calls -= 1
        if self.calls < 0:
            raise _TooSlow
        if depth > 6 or not expr:
            return False
        if _recursion_is_source(expr):
            return True
        calls, variables = taint._names(expr)
        for call in calls:
            for ret in self.returns.get(call, []):
                if self.tainted(ret, depth + 1):
                    return True
        if self.env and re.search(r"\bprocess\.env\b", expr):
            for rhs in self.env:
                if self.tainted(rhs, depth + 1):
                    return True
        for ident in variables:
            for rhs in self.assign.get(ident, []):
                if rhs.strip() == ident:
                    continue
                if self.tainted(rhs, depth + 1):
                    return True
        return False


def _recursion_find_tainted_sink(source: str) -> int | None:
    """`_ts_stdio_taint.find_tainted_sink` as it was through 0.6.39, but for its
    sinks: `StdioServerTransport` starts no process and is no longer one."""
    src = source.encode("utf-8", errors="replace")
    tree = taint._load().parse(src)
    model = _RecursionModel(tree.root_node, src)
    for node in taint._walk(tree.root_node):
        if node.type != "new_expression":
            continue
        ctor = node.child_by_field_name("constructor")
        if ctor is None or _text(ctor, src) != "StdioClientTransport":
            continue
        args = node.child_by_field_name("arguments")
        if args is None:
            continue
        for prop in taint._walk(args):
            if prop.type == "pair":
                key = prop.child_by_field_name("key")
                value = prop.child_by_field_name("value")
                if key is None or value is None or _text(key, src).strip("\"'") not in ("command", "args"):
                    continue
                if model.tainted(_text(value, src)):
                    return int(node.start_point[0]) + 1
            elif prop.type == "shorthand_property_identifier":
                name = _text(prop, src)
                if name in ("command", "args") and model.tainted(name):
                    return int(node.start_point[0]) + 1
        for child in args.children:
            if child.type == "identifier" and model.tainted(_text(child, src)):
                return int(node.start_point[0]) + 1
    return None


def _agrees(text: str) -> bool | None:
    """Do the search and the recursion answer alike, for the file and for every
    `command` / `args` value and options name in it, each asked alone and all
    asked at once? None when the recursion ran out of calls."""
    src = text.encode("utf-8", errors="replace")
    root = taint._load().parse(src).root_node
    model = taint._Model(root, src)
    queries = [q for t in model.transports for q in (*t.members, *t.options)]
    tainted = model.tainted(queries)
    try:
        old = _RecursionModel(root, src)
        each = [old.tainted(q) for q in queries]
        line = _recursion_find_tainted_sink(text)
    except _TooSlow:
        return None
    alone = [q in taint._Model(root, src).tainted([q]) for q in queries]
    return each == [q in tainted for q in queries] == alone and line == taint.find_tainted_sink(text)


_SOURCES = ["req.body.cmd", "request.query.x", "ctx.params.p", "context.headers.h", "process.env.MCP_CMD",
            "JSON.parse(raw)", "await fetch(u)", "await axios.get(u)", "req.bodyx", "process.env", "reqXbody.y"]


def _program(rng: random.Random) -> str:
    """A random file of bindings, destructuring (defaults, nesting), named and
    unnamed functions, cycles, chains past six steps, and transports, nested ones
    included, with `command` / `args` written plain, quoted and shorthand."""
    names = [f"v{i}" for i in range(rng.randint(3, 10))]
    fns = [f"f{i}" for i in range(rng.randint(1, 4))]

    def expr(depth: int = 0) -> str:
        r = rng.random()
        if r < 0.30:
            return rng.choice(names)
        if r < 0.40:
            return rng.choice(_SOURCES)
        if r < 0.47:
            # Bound names in a string, a template's text, a comment and as a
            # property, none of which reads the binding.
            return rng.choice(['"/usr/bin/x"', "1", "'a'", "x$", "$", "`plain`", "'v1'", "`v0 ${1}`",
                               "/* v2 */ 0", "o.v1"])
        if depth > 2:
            return rng.choice(names)
        r = rng.random()
        if r < 0.2:
            return " + ".join(expr(depth + 1) for _ in range(rng.randint(2, 3)))
        if r < 0.35:
            return "`" + "".join("${" + expr(depth + 1) + "}-" for _ in range(rng.randint(1, 2))) + "`"
        if r < 0.55:
            return f"{rng.choice(fns)}({expr(depth + 1)})"
        if r < 0.65:
            return f"{expr(depth + 1)}.{rng.choice(['command', 'x', 'body', 'v0'])}"
        if r < 0.75:
            return "{ k: " + expr(depth + 1) + " }"
        if r < 0.85:
            return "[" + expr(depth + 1) + ", " + expr(depth + 1) + "]"
        return f"({expr(depth + 1)})"

    def pattern(depth: int = 0) -> str:
        parts = []
        for _ in range(rng.randint(1, 3)):
            name = rng.choice(names)
            r = rng.random()
            if r < 0.4 or depth >= 2:
                parts.append(name)
            elif r < 0.6:
                parts.append(f"{name} = {expr(2)}")
            elif r < 0.8:
                parts.append(f"{rng.choice(['k', 'body', name])}: {pattern(depth + 1)}")
            else:
                parts.append(f"{name} = (() => {{ const {pattern(depth + 1)} = {expr(2)}; return {name}; }})()")
        if rng.random() < 0.3:
            return "[" + ", ".join(part.split(":")[-1].strip() for part in parts) + "]"
        return "{ " + ", ".join(parts) + " }"

    def statement(depth: int = 0) -> str:
        r = rng.random()
        if r < 0.25:
            return f"{rng.choice(['const', 'let', 'var'])} {rng.choice(names)} = {expr()};"
        if r < 0.38:
            return f"{rng.choice(names)} = {expr()};"
        if r < 0.50:
            return f"const {pattern()} = {expr()};"
        if r < 0.62 and depth < 2:
            body = " ".join(statement(depth + 1) for _ in range(rng.randint(0, 2)))
            return f"function {rng.choice(fns)}(p) {{ {body} return {expr()}; }}"
        if r < 0.68 and depth < 2:
            return f"class C{rng.randint(0, 9)} {{ {rng.choice(fns)}() {{ return {expr()}; }} }}"
        if r < 0.74 and depth < 2:
            return (f"const {rng.choice(names)} = function {rng.choice(fns)}() "
                    f"{{ {statement(depth + 1)} return {expr()}; }};")
        if r < 0.78:
            return f"const {rng.choice(names)} = () => {{ return {expr()}; }};"
        if r < 0.84:
            k = rng.randint(2, 9)
            chain = [f"const c{k}_0 = {rng.choice(_SOURCES[:7])};"]
            chain += [f"const c{k}_{i} = c{k}_{i - 1};" for i in range(1, k)]
            chain.append(f"const {rng.choice(names)} = c{k}_{k - 1};")
            return " ".join(chain)
        if r < 0.88:
            a, b = rng.choice(names), rng.choice(names)
            return f"{a} = {b}; {b} = {a};"
        if r < 0.91:
            return rng.choice([f"process.env.{rng.choice(names)} = {expr()};",
                               f"process.env['K'] ??= {expr()};",
                               f"Object.assign(process.env, {expr()});"])
        return sink(depth)

    def sink(depth: int = 0) -> str:
        ctor = rng.choice(["StdioClientTransport", "StdioServerTransport", "StdioClientTransport", "Other"])
        r = rng.random()
        if r < 0.15:
            return f"new {ctor}({rng.choice(names)});"
        if r < 0.25:
            return f"const {{ command, args }} = {expr()}; new {ctor}({{ command, args }});"
        members = []
        for key in rng.sample(["command", "args", '"command"', "'\"args\"'", "env", "cwd"], rng.randint(1, 3)):
            if rng.random() < 0.15 and depth < 2:
                members.append(f"{key}: {sink(depth + 1).rstrip(';')}")
            else:
                members.append(f"{key}: {expr()}")
        return f"new {ctor}({{ {', '.join(members)} }});"

    return _IMPORT + "\n".join(statement() for _ in range(rng.randint(3, 14))) + "\n" + sink() + "\n"


@requires_grammar
def test_the_search_answers_as_the_recursion_did_on_every_committed_source() -> None:
    assert len(_COMMITTED_SOURCES) > 150, "the fixture tree moved"
    with_transports = 0
    for path in _COMMITTED_SOURCES:
        text = path.read_text(encoding="utf-8", errors="replace")
        assert _agrees(text) is True, path
        with_transports += any(ctor in text for ctor in ("StdioClientTransport", "StdioServerTransport"))
    assert with_transports >= 8


@requires_grammar
@pytest.mark.parametrize(("label", "body", "fires"), _BOTH_PATHS, ids=[c[0] for c in _BOTH_PATHS])
def test_the_search_answers_as_the_recursion_did_on_each_shape(label: str, body: str, fires: bool) -> None:
    assert _agrees(_IMPORT + body) is True, label


# Shapes the generated programs reach too rarely, each with the line the
# recursion reported (the import is line 1), or None.
_SEARCH_SHAPES = [
    ("a-return-in-a-function-inside-the-helper",
     "function outer() {\n  function inner() { return req.body.cmd; }\n  return 'x';\n}\n"
     "export function h() {\n  return new StdioClientTransport({ command: outer(), args: [] });\n}\n", 7),
    ("a-transport-inside-another-reports-the-outer",
     "export function h(req: any) {\n  return new StdioClientTransport({\n    env: new StdioClientTransport({\n"
     "      command: req.body.cmd,\n    }),\n  });\n}\n", 3),
    ("an-options-name-inside-a-transport-is-its-own",
     "export function h(req: any) {\n  const opts = { command: req.body.cmd };\n"
     "  return new StdioClientTransport({\n    env: new StdioClientTransport(opts),\n  });\n}\n", 5),
    ("a-name-bound-by-the-pattern-a-default-sits-in",
     "export function h(req: any, other: any) {\n"
     "  const { a = (() => { const { b } = other; return b; })() } = req.body;\n"
     "  return new StdioClientTransport({ command: b, args: [] });\n}\n", 4),
    ("a-method-return", "class Builder {\n  build() { return req.query.c; }\n}\n"
     "export function h(x: Builder) {\n  return new StdioClientTransport({ command: x.build(), args: [] });\n}\n", 6),
    ("a-named-function-expression", "const pick = function chosen() { return req.query.bin; };\n"
     "export function h() {\n  return new StdioClientTransport({ command: chosen(), args: [] });\n}\n", 4),
    ("a-function-held-by-a-name-is-read-as-its-text", "const pick = function () { return req.query.bin; };\n"
     "export function h() {\n  return new StdioClientTransport({ command: pick(), args: [] });\n}\n", 4),
    ("a-call-to-nothing-defined", "export function h() {\n"
     "  return new StdioClientTransport({ command: missing(), args: [] });\n}\n", None),
    ("a-cycle-with-no-source", "let a = b;\nlet b = a;\n"
     "export function h() {\n  return new StdioClientTransport({ command: a, args: [b] });\n}\n", None),
]


@requires_grammar
@pytest.mark.parametrize(("label", "body", "line"), _SEARCH_SHAPES, ids=[c[0] for c in _SEARCH_SHAPES])
def test_the_search_reports_the_line_the_recursion_did(label: str, body: str, line: int | None) -> None:
    assert _recursion_find_tainted_sink(_IMPORT + body) == line, "the recursion's own answer"
    assert taint.find_tainted_sink(_IMPORT + body) == line, label
    assert _agrees(_IMPORT + body) is True, label


@requires_grammar
def test_the_search_answers_as_the_recursion_did_on_generated_programs() -> None:
    rng = random.Random(20261206)
    compared = fired = 0
    for _ in range(300):
        text = _program(rng)
        verdict = _agrees(text)
        if verdict is None:
            continue
        assert verdict, text
        compared += 1
        fired += taint.find_tainted_sink(text) is not None
    # A few programs fan out too far for the recursion's budget; the rest are a
    # mix of transports that fire and transports that do not.
    assert compared >= 270
    assert 0.3 * compared < fired < 0.9 * compared


def _steps(n: int) -> str:
    """A request value `n` assignments from the transport."""
    return (_IMPORT + "export function connect(req: any) {\n  const step1 = req.body.command;\n"
            + "".join(f"  const step{i} = step{i - 1};\n" for i in range(2, n + 1))
            + f"  return new StdioClientTransport({{ command: step{n}, args: [] }});\n}}\n")


def _helpers(n: int) -> str:
    """A request value `n` helper returns from the transport."""
    return (_IMPORT + "function h1(req: any) { return req.body.command; }\n"
            + "".join(f"function h{i}(req: any) {{ return h{i - 1}(req); }}\n" for i in range(2, n + 1))
            + f"export function connect(req: any) {{\n  return new StdioClientTransport({{ command: h{n}(req) }});\n}}\n")


@requires_grammar
def test_a_value_six_assignments_from_its_source_is_followed_and_seven_is_not() -> None:
    from agent_audit_kit.rules.builtin import RULES

    assert taint.find_tainted_sink(_steps(6)) is not None
    assert taint.find_tainted_sink(_steps(7)) is None
    assert taint.find_tainted_sink(_helpers(6)) is not None
    assert taint.find_tainted_sink(_helpers(7)) is None
    assert _recursion_find_tainted_sink(_steps(7)) is None, "the recursion stopped at six too"
    assert _recursion_find_tainted_sink(_helpers(7)) is None, "the recursion stopped at six too"
    assert ("a value more than six assignments or helper returns away from its source is not followed"
            in RULES[RULE].limitations)


# --- what one file may cost --------------------------------------------------
#
# The text of a value holds the text of every value nested in it, so n nested
# declarations held n squared characters, and the search reads each value it
# reaches. What the walk and the search read is capped; past the cap the file
# is refused, not judged.


def _nested_values(depth: int, source: str = "req.body.command") -> str:
    """A command reaching the transport through values nested `depth` deep, its
    source more than 1,024 characters back, so the fallback misses it too."""
    return (_IMPORT + f"export function connect(req: any) {{\n  const cmd = {source};\n"
            + "".join(f"  const a{i} = () => {{\n" for i in range(depth))
            + "  return cmd;\n" + "  };\n" * depth
            + "  return new StdioClientTransport({ command: a0(), args: [] });\n}\n")


def _read_by(text: str) -> int:
    """Bytes the walk and the search read for `text` (set the cap out of the way first)."""
    src = text.encode("utf-8")
    model = taint._Model(taint._load().parse(src).root_node, src)
    model.tainted(q for t in model.transports for q in (*t.members, *t.options))
    return max(taint._READ_FLOOR, taint._READ_FACTOR * len(src)) - model.allowance


@requires_grammar
def test_the_read_cap_holds_at_its_edge(monkeypatch: pytest.MonkeyPatch) -> None:
    text = _nested_values(40)
    line = text.count("\n") - 1
    assert _recursion_find_tainted_sink(text) == line
    monkeypatch.setattr(taint, "_READ_FACTOR", 0)
    monkeypatch.setattr(taint, "_READ_FLOOR", 10**9)
    read = _read_by(text)
    monkeypatch.setattr(taint, "_READ_FLOOR", read)
    assert taint.find_tainted_sink(text) == line
    monkeypatch.setattr(taint, "_READ_FLOOR", read - 1)
    with pytest.raises(taint.TooMuchText):
        taint.find_tainted_sink(text)
    # The factor multiplies the file's size in bytes, and the larger of the two counts.
    size = len(text.encode("utf-8"))
    enough = -(-read // size)
    monkeypatch.setattr(taint, "_READ_FLOOR", 0)
    monkeypatch.setattr(taint, "_READ_FACTOR", enough)
    assert taint.find_tainted_sink(text) == line
    monkeypatch.setattr(taint, "_READ_FACTOR", enough - 1)
    with pytest.raises(taint.TooMuchText):
        taint.find_tainted_sink(text)


def test_the_read_cap_is_the_one_the_limitation_states() -> None:
    from agent_audit_kit.rules.builtin import RULES

    stated = (f"would read more than {taint._READ_FACTOR} times the file's size in their text, "
              f"or {taint._READ_FLOOR:,} bytes if that is more, is not judged: it is reported as "
              "AAK-INTERNAL-SCANNER-FAIL")
    assert stated in RULES[RULE].limitations
    assert RULES[RULE].limitations.endswith("A source file over 512 KB is not read.")


@requires_grammar
def test_a_file_past_the_read_cap_is_reported_as_not_judged(tmp_path: Path) -> None:
    from agent_audit_kit.engine import run_scan

    (tmp_path / "server.ts").write_text(_nested_values(400), encoding="utf-8")
    result = run_scan(project_root=tmp_path, rules=[RULE])
    refused = [f for f in result.findings if f.rule_id == "AAK-INTERNAL-SCANNER-FAIL"]
    assert [f.file_path for f in refused] == ["server.ts"]
    assert "nested too deeply for the data-flow check to read" in refused[0].evidence
    assert RULE not in {f.rule_id for f in result.findings}


@requires_grammar
def test_values_are_read_only_when_the_search_reaches_them() -> None:
    """2,000 nested values that no transport reads: the walk held the text of
    each, about 50 MB for this 50 KB file, before the search began."""
    import tracemalloc

    text = (_IMPORT + "".join(f"const a{i} = () => {{\n" for i in range(2000)) + "return 1;\n"
            + "};\n" * 2000 + 'new StdioClientTransport({ command: "node", args: [] });\n')
    tracemalloc.start()
    try:
        assert taint.find_tainted_sink(text) is None
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 10_000_000, peak


_CHILD = """
import sys, time
from agent_audit_kit.scanners import _ts_stdio_taint as taint
text = open(sys.argv[1], encoding="utf-8").read()
start = time.process_time()
try:
    taint.find_tainted_sink(text)
    verdict = "judged"
except taint.TooMuchText:
    verdict = "refused"
print(verdict, time.process_time() - start)
"""


@requires_grammar
def test_values_nested_past_the_cap_are_refused_in_linear_time(tmp_path: Path) -> None:
    """A nest that reaches no source, which the recursion read every path of:
    500 values ran for more than a minute. Each file runs in a child with a
    timeout, so a search with no cap fails here instead of holding the suite."""
    import os
    import subprocess

    paths = os.pathsep.join(filter(None, (str(_REPO), os.environ.get("PYTHONPATH"))))
    seconds = []
    for depth in (1_500, 15_000):
        source = tmp_path / f"nest{depth}.ts"
        source.write_text(_nested_values(depth, source='"/usr/bin/node"'), encoding="utf-8")
        assert source.stat().st_size < 512_000, "under the reader's cap"
        done = subprocess.run([sys.executable, "-c", _CHILD, str(source)], capture_output=True, text=True,
                              timeout=120, env={**os.environ, "PYTHONPATH": paths}, cwd=tmp_path, check=True)
        verdict, cpu = done.stdout.split()
        assert verdict == "refused", depth
        seconds.append(float(cpu))
    assert seconds[1] < 5.0
    assert seconds[1] < 40 * seconds[0] + 0.25, seconds


# --- the grammar loads wherever tree-sitter does -----------------------------


def test_an_installed_tree_sitter_loads_the_grammar() -> None:
    """py-tree-sitter 0.21 and 0.22 import but cannot build this parser (0.21
    wants `Language(ptr, name)`, 0.22 an int pointer, and tree-sitter-typescript
    0.23 returns a capsule), and `_load()` then returned None, so an install
    that asked for data flow got proximity in silence."""
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_typescript")
    assert taint.available()


def test_the_taint_extra_asks_for_the_tree_sitter_the_parser_needs() -> None:
    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib

    extra = tomllib.loads((_REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"][
        "optional-dependencies"]["taint"]
    # 0.25 on 3.10+: the C#, Go, Rust and PHP grammars pip picks there are ABI 15,
    # which 0.23 and 0.24 cannot load. 0.23.2 is the newest py-tree-sitter for 3.9.
    floors = [req for req in extra if req.startswith("tree-sitter>") or req.startswith("tree-sitter;")]
    assert sorted(floors) == ["tree-sitter>=0.23; python_version < '3.10'",
                              "tree-sitter>=0.25; python_version >= '3.10'"], extra
