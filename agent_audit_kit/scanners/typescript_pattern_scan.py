"""TypeScript and JavaScript tool-handler data flow, and sink patterns.

Two arms decide AAK-TAINT-001 to -005 here.

The data-flow arm (`_taint`, with the `taint` extra's tree-sitter grammar)
reads a file that registers tools in a way it recognises (the MCP TypeScript
SDK, FastMCP, the Vercel AI SDK, OpenAI Agents JS, Mastra, LangChain.js,
Genkit, a `createTool` or `defineTool` factory) and reports a sink only when a
tool handler's parameter reaches it, within the handler or one function the
file defines. In such a file it replaces the patterns below: they report every
sink in an MCP-looking file, reached or not, and the same sink twice would be
the same defect twice. Its findings end `[data flow]`.

The pattern arm is what ran before: regular expressions for dangerous sinks
(eval, child_process.exec, fs.writeFile, SQL template literals) in files that
look like an MCP server, with no flow from a source to the sink. It reads the
files the data-flow arm did not decide: every file without the grammar, and,
with it, a file whose tools are registered in a way the engine does not
recognise. Its findings end in a tag saying which of the two it was.

AAK-MCP-TOOL-ARG-OSCMD-001 (a shell command composed at the process boundary
of a tool handler) stays a pattern rule under both arms.

For the Python taint analyzer, see `scanners/taint_analysis.py`.
"""

from __future__ import annotations

import copy
import dataclasses
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners import _taint
from agent_audit_kit.scanners._helpers import kept_dirs, make_finding, read_text_refusing, refuse, relative_posix
from agent_audit_kit.scanners._taint import _ts as _ts_flow

# ---- Patterns that indicate an MCP server implementation ----
# `@tool` sits outside the leading `\b` here and in `_TOOL_HANDLER_RE`: a
# boundary before `@` needs a word character in front, so inside it a `@tool`
# decorator at the start of a line never matched, and a file whose only marker
# it was went unread.
_MCP_SERVER_RE = re.compile(r"(?:\bM(?:cp|CP)Server|(?i:@tool))\b")
# A TypeScript file is a server when it names the class `McpServer` (spelled
# so, or `MCPServer`) or `@tool`, or names `createServer`, or `McpServer` in
# another case, beside one of the JavaScript gate's markers (`_JS_MCP_SERVER_RE`:
# an import of the SDK's server modules, 1.x or 2.x, a registered tool, a
# `setRequestHandler(CallToolRequestSchema` call). This gate was never measured
# until 16 vendors' MCP server repositories, pinned on 25 Dec 2026, were scanned
# with it. `createServer` alone is also Node's `http.createServer`,
# `net.createServer` and `tls.createServer`: 20 files were in scope through it
# alone (18 test files, a profiling script that is an MCP client and a CLI's
# local daemon), none of them a server or a tool handler, and they held all 34
# AAK-TAINT-001 and 147 of the 150 AAK-TAINT-003 pattern findings there, with or
# without the grammar. `McpServer` was matched in any case, so a variable or a
# property named `mcpServer` did the same for 41 files, none of which registers
# a tool, and the one finding they held sat in a script that writes a README.
# Requiring a marker beside either word removed those 182 and no other; a file
# with the markers but none of these words stays out, as before. The
# repository's own TypeScript fixtures lost 2 findings, both in a
# stdio-to-WebSocket gateway that spawns a command read from its environment.
_SERVER_WORD_RE = re.compile(r"\b(?:createServer|McpServer)\b", re.IGNORECASE)

# ---- Dangerous sink patterns mapped to AAK-TAINT rules ----
#
# Each entry: (compiled regex, rule_id, description)
# These are pattern matches on file contents. A positive finding means
# "a dangerous sink was called somewhere in a file that looks like an MCP
# server" — NOT "user input reaches this sink".

_DANGEROUS_SINKS: list[tuple[re.Pattern[str], str, str]] = [
    # AAK-TAINT-002: eval() usage
    (
        re.compile(r"\beval\s*\("),
        "AAK-TAINT-002",
        "eval() call detected in MCP server file",
    ),
    # AAK-TAINT-001: child_process exec/spawn. This is the module-qualified
    # call; `_scan_file` swaps in `_child_process_sink`, which adds the names
    # the file binds to the module or imports from it.
    (
        re.compile(
            r"(?<![\w$.])child_process\s*\??\.\s*(?:exec|execSync|spawn|spawnSync)\s*\(",
        ),
        "AAK-TAINT-001",
        "child_process exec/spawn call detected in MCP server file",
    ),
    # AAK-TAINT-003: fs.writeFileSync / fs.writeFile with potential user input
    (
        re.compile(
            r"\b(?:fs\s*\.\s*)?(?:writeFileSync|writeFile|appendFileSync|appendFile)\s*\(",
        ),
        "AAK-TAINT-003",
        "fs write call detected in MCP server file",
    ),
    # AAK-TAINT-005: raw / interpolated SQL execution sink.
    #
    # Parity with the Python taint engine (cursor/connection/session.execute)
    # and the Rust scanner (sql!/query! with format!). The OX Security MCP
    # disclosure class includes Node/TS MCP servers with SQL injection
    # (e.g. astro-mcp-server, CVE-2026-7591), so the TS/JS scanner must
    # flag the same shape: SQL built by string interpolation/concatenation
    # reaching a query/execute call, plus the explicitly-unsafe raw APIs.
    #
    # Tight by design to avoid flagging parameterized queries
    # (`db.query("SELECT ... WHERE id = $1", [id])`), which use placeholder
    # args, not template interpolation. Matches:
    #   - Prisma  $queryRawUnsafe(...) / $executeRawUnsafe(...)
    #   - knex    .raw(`...${...}...`)  (raw SQL with interpolation)
    #   - any     .query(`...${...}`) / .execute(`...${...}`)  (interpolated)
    #   - any     .query("..." + x) / .execute('...' + x)      (concatenated)
    (
        re.compile(
            # Prisma explicitly-unsafe raw APIs
            r"\$(?:query|execute)RawUnsafe\s*\("
            # knex / driver .raw() with an interpolated template literal
            r"|\.\s*raw\s*\(\s*`[^`]*\$\{"
            # .query()/.execute() with an interpolated template literal
            r"|\.\s*(?:query|execute)\s*\(\s*`[^`]*\$\{"
            # .query()/.execute() with string concatenation
            r"|\.\s*(?:query|execute)\s*\(\s*['\"][^'\"]*['\"]\s*\+"
        ),
        "AAK-TAINT-005",
        "raw/interpolated SQL execution sink detected in MCP server file",
    ),
]


# ---- AAK-MCP-TOOL-ARG-OSCMD-001 (CVE-2026-78430) ---------------------------
#
# Narrower than AAK-TAINT-001 above, deliberately. That rule fires on ANY
# child_process call in a file that mentions an MCP server, which says nothing
# about how the command was built -- `execFile(bin, argv)` trips it just as
# readily as `exec(`${bin} ${arg}`)`. Two further conditions have to hold here:
#
#   1. the file handles tool CALLS, not merely defines a server, and
#   2. the command is COMPOSED at the call site -- a template literal carrying
#      an interpolation, or a string concatenation -- or the call explicitly
#      opts into a shell with `shell: true`.
#
# `execFile('ffmpeg', ['-i', input, '-f', format])` satisfies neither and stays
# quiet. That is the negative fixture, and it is exactly the shape the rule's
# remediation asks for, so the rule going quiet on it is the point rather than
# a coverage gap.
#
# Still a pattern scan, not taint: it proves the command was composed at a
# process boundary inside a tool handler, not that the interpolated value
# reached it from the arguments object. The rule text says so.

_TOOL_HANDLER_RE = re.compile(
    r"(?:\b(?:handleToolCall|CallToolRequestSchema|setRequestHandler"
    r"|server\s*\.\s*tool)|@tool)\b"
    r"|['\"]tools/call['\"]"
)

# exec()/execSync() whose FIRST argument is built on the spot.
_EXEC_COMPOSED_RE = re.compile(
    r"\b(?:child_process\s*\.\s*)?exec(?:Sync)?\s*\(\s*"
    r"(?:`[^`]*\$\{"                      # exec(`ffmpeg -f ${format}`)
    r"|['\"][^'\"]*['\"]\s*\+"            # exec("ffmpeg -f " + format)
    r"|[A-Za-z_$][\w$]*\s*\+)"            # exec(base + format)
)

# Any process API that opts into a shell. Split in two so the `shell: true`
# may sit on a later line of the same call without the call itself drifting:
# matching them jointly over a window would also fire on the line ABOVE the
# call, whose window happens to contain both tokens.
_PROC_CALL_OPEN_RE = re.compile(
    r"\b(?:child_process\s*\.\s*)?"
    r"(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\("
)
_SHELL_TRUE_RE = re.compile(r"\bshell\s*:\s*true\b")

_SHELL_OPT_LOOKAHEAD_LINES = 2

_ARG_OSCMD_RULE = "AAK-MCP-TOOL-ARG-OSCMD-001"
# The generic sink rule this one supersedes when both would fire on one line.
_SUPERSEDED_RULE = "AAK-TAINT-001"


def _is_mcp_server_file(source: str) -> bool:
    """Return True if the file contains MCP server patterns: the class
    `McpServer` or `@tool`, or `createServer` or another case of `McpServer`
    beside what makes a JavaScript file a server."""
    if _MCP_SERVER_RE.search(source):
        return True
    return bool(_SERVER_WORD_RE.search(source) and _JS_MCP_SERVER_RE.search(source))


def _is_tool_handler_file(source: str) -> bool:
    """Return True if the file dispatches tool CALLS, not just defines a server.

    A handler module (``src/tools/handlers.ts`` in CVE-2026-78430) need not
    mention ``McpServer`` at all, so this is checked alongside
    ``_is_mcp_server_file`` rather than after it.
    """
    return bool(_TOOL_HANDLER_RE.search(source))


def _composes_shell_command(line: str, window: str) -> bool:
    """Whether this line hands a shell-composed command to a process API."""
    if _EXEC_COMPOSED_RE.search(line):
        return True
    return bool(_PROC_CALL_OPEN_RE.search(line) and _SHELL_TRUE_RE.search(window))


# JavaScript is gated on an MCP server itself. When `.js` began to be read, the
# gate above put ordinary Node files in scope: its `createServer` is also Node's
# `http.createServer`, so a static dev server, a test helper and an Electron main
# process all read as MCP servers. Naming the SDK was not enough either: on
# 2,016 JavaScript files from code search, a gate of `McpServer`,
# `@modelcontextprotocol/sdk`, `server.tool(` or `CallToolRequestSchema` gave
# 500 findings, and a third were not in a server or tool handler (MCP clients,
# hosts with a `class McpServer` of their own, build, eval and test scripts).
# So a JavaScript file is a server when it imports the SDK's server modules,
# registers a tool, or handles `CallToolRequestSchema`; and it handles tool
# calls when it names a handler marker other than `'tools/call'`, the method a
# client sends. Fixed before a second sample of 1,428 files was drawn, these
# gates gave 337 findings there, 86.1% in a server or handler and naming their
# sink (87.6% of 330 without AAK-TAINT-002, below). Neither sample measured the
# TypeScript gate above; its `createServer` now counts only beside these markers.
#
# SDK 2.x moved the server modules into a package of their own,
# `@modelcontextprotocol/server` (its root and subpaths such as `/stdio`), and
# an import of it counts as one of 1.x's `sdk/server/...` does. Until it did, a
# 2.x server registering tools on a variable not named `server`, or handling
# `'tools/call'` by its method string, was not read. 1.x kept its HTTP
# transport, its Express helpers and its OAuth helpers under `sdk/server/` as
# well, and 2.x moved them to `@modelcontextprotocol/node`, `/express`, `/hono`
# and `/fastify`, and to `@modelcontextprotocol/server-legacy` (a frozen copy
# of 1.x's SSE transport and OAuth helpers), so an import of one of those counts
# too. Another package (`server-filesystem`, `client`) and the name outside an
# import (`vi.mock(...)`, a path in a string, a key in an object) do not. The
# middleware and legacy packages, imported by 17 files of the 18 repositories
# below, put none in scope that was not already. On the 16 vendors'
# repositories that measured the TypeScript gate it put 2 files back in scope
# (a `createServer` entry point and its test) and no finding; on two more MCP
# framework repositories, 12 files, JavaScript and TypeScript, and one
# finding, in a script that smoke-tests a build, which the fixed-call check
# below (`_fixed_value`) now reads as running a fixed command.
#
# The handler gate took a bare `setRequestHandler` or `CallToolRequestSchema`
# as well, but a client registers handlers with the same method (an
# elicitation handler that opens the URL a server sent got a CRITICAL) and a
# script imports the schema to build a request. It takes the registration
# itself now, `setRequestHandler(CallToolRequestSchema, ...)`. The six files of
# the second sample with an AAK-MCP-TOOL-ARG-OSCMD-001 finding all pass it,
# five through that registration and one through `server.tool`.
_JS_MCP_SERVER_RE = re.compile(
    r"""(?:\bfrom\s*|\b(?:require|import)\s*\(\s*)[`'"][^`'"\n]*@modelcontextprotocol/"""
    r"""(?:sdk/(?:dist/(?:cjs|esm)/)?server\b"""
    r"""|(?:server(?:-legacy)?|node|express|hono|fastify)(?=[/`'"]))"""
    r"|\bserver\s*\.\s*(?:tool|registerTool)\s*\("
    r"|setRequestHandler\s*\(\s*CallToolRequestSchema"
)
_JS_TOOL_HANDLER_RE = re.compile(
    r"\b(?:handleToolCall|server\s*\.\s*tool)\b|@tool\b"
    r"|\bsetRequestHandler\s*\(\s*CallToolRequestSchema\b"
)
# AAK-TAINT-002 stays TypeScript-only. In JavaScript MCP servers from code
# search, 1 of 12 `eval(` matches was an eval call; the rest sat in strings or
# regular expressions, or named a method `eval` (`async eval({ js })`,
# `pw.eval(...)`). The other rules cleared 80% there.
_TS_ONLY_RULES = frozenset({"AAK-TAINT-002"})
_JS_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs"})

_CP_MODULE = r"""['"](?:node:)?child_process['"]"""
_CP_METHODS = frozenset({"exec", "execSync", "spawn", "spawnSync"})


# The patterns below read the names a file binds to a module. They were written
# for child_process, and the same patterns read the names a file binds to `path`
# and `url` (`_PATH_BINDINGS`), with `module` the quoted module name.
def _load(module: str) -> str:
    """`require('child_process')` or a dynamic `await import('child_process')`."""
    return rf"(?:require|(?:await\s+)?import)\s*\(\s*{module}\s*\)"


def _load_p(module: str) -> str:
    """The same, or the same in parentheses: `(await import('child_process'))`."""
    load = _load(module)
    return rf"(?:\(\s*{load}\s*\)|{load})"


_CP_LOAD = _load(_CP_MODULE)
_CP_LOAD_P = _load_p(_CP_MODULE)
# An import or destructuring list, its body bounded. `[^}]*` read to the end of
# the file from every unclosed `let {` or `import a, {`, so 80,000 of them
# (0.48 MB) took 183 s and a 0.24 MB server.ts 34 s. A brace ends the list, and
# no real one comes near 2,000 characters.
_CP_LIST = r"\{([^{}]{0,2000})\}"
# A dynamic import's promise and the callback it hands the module to:
# `import('child_process').then(cp => ...)`, `.then((cp) => ...)`,
# `.then(async function (cp) {...})`. Every `\s*` follows a token that must be
# there. With `function\b\s*` and an optional name before a `\s*` of its own,
# and the alias pattern's `\(?\s*` after that, two or three `\s*` stood side by
# side wherever the optional tokens were absent, and a match failing after a run
# of blanks split the run every way: 160,000 blanks took 224 s, and
# `.then(function` followed by 4,000 blanks, a 4 KB file, 177 s.
def _then(module: str) -> str:
    return rf"\bimport\s*\(\s*{module}\s*\)\s*\.\s*then\s*\(\s*(?:async\b\s*)?"


# A function callback's head, up to and with the `(` of its parameter list.
# The `(` was optional after an optional name, so a callback naming no parameter
# had its name cut short and its last letter read as one:
# `.then(function load() {...})` bound `d`.
_CP_FUNCTION_HEAD = r"(?:function\b\s*(?:[A-Za-z_$][\w$]*\s*)?)?\(\s*"
class _BindingPatterns(NamedTuple):
    alias: re.Pattern[str]
    this_alias: re.Pattern[str]
    named: re.Pattern[str]
    member: re.Pattern[str]


def _binding_patterns(module: str, methods: frozenset[str]) -> _BindingPatterns:
    """The patterns that read a file's names for `module` and its `methods`."""
    load_p = _load_p(module)
    then = _then(module)
    # A name bound to the module. Any assignment of the module to a name binds it
    # (`require(...).exec` is a member, below): `const cp = require('child_process')`,
    # a second declarator (`const fs = require('fs'), cp = require(...)`), a name
    # declared first and assigned later (`let cp; cp = require(...)`), `await
    # import(...)` in parentheses or not, and TypeScript's `import cp = require(...)`.
    # Only a `const`, `let` or `var` declaration used to count. `==` and `=>` are not
    # assignments, and a property (`obj.cp = ...`) binds no name. Then `import cp
    # from ...`, `import * as cp from ...` and the parameter of a `.then` callback.
    alias = re.compile(
        rf"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?![=>])\s*{load_p}(?!\s*\??\.)"
        rf"|\bimport\s+(?:\*\s*as\s+)?([A-Za-z_$][\w$]*)\s*(?:,\s*\{{[^{{}}]{{0,2000}}\}}\s*)?from\s*{module}"
        rf"|{then}(?:{_CP_FUNCTION_HEAD})?(?!(?:async|function)\b)([A-Za-z_$][\w$]*)"
    )
    # `this.cp = require('child_process')`, called as `this.cp.exec(...)`. Another
    # object's property is not followed.
    this_alias = re.compile(
        rf"\bthis\s*\.\s*([A-Za-z_$][\w$]*)\s*=(?![=>])\s*{load_p}(?!\s*\??\.)"
    )
    # Names imported from it: `const { exec, spawn: run } = require(...)` or
    # `= await import(...)`, `import { execSync as sh } from ...`,
    # `import cp, { exec } from ...`, and `.then(({ exec }) => ...)`. A `default`
    # item binds the module itself: `.then(({ default: cp }) => ...)`.
    named = re.compile(
        rf"\b(?:const|let|var)\s*{_CP_LIST}\s*=\s*{load_p}"
        rf"|\bimport\s*(?:[A-Za-z_$][\w$]*\s*,\s*)?{_CP_LIST}\s*from\s*{module}"
        rf"|{then}{_CP_FUNCTION_HEAD}{_CP_LIST}"
    )
    # A method taken off the module as it is loaded: `const run = require(...).exec`.
    member = re.compile(
        rf"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?![=>])\s*{load_p}"
        rf"\s*\??\.\s*({'|'.join(sorted(methods))})\b"
    )
    return _BindingPatterns(alias, this_alias, named, member)


_CP_BINDINGS = _binding_patterns(_CP_MODULE, _CP_METHODS)
# A list destructured from a plain name, `const { exec } = cp`, read once the
# names bound to the module are known.
_CP_DESTRUCTURE_RE = re.compile(
    rf"\b(?:const|let|var)\s*{_CP_LIST}\s*=\s*([A-Za-z_$][\w$]*)(?![\w$])(?!\s*(?:\??\.|\(|\[))"
)
# One item of such a list, matched stripped (`exec`, `spawn: run`,
# `execSync as sh`): with a `\s*` at either end as well as around the separator,
# two adjacent ones split a run of blanks every way.
_CP_ITEM_RE = re.compile(r"([A-Za-z_$][\w$]*)(?:\s*(?::|\bas\b)\s*([A-Za-z_$][\w$]*))?")
# A call: a bare name, or a method on a name through `.` or `?.`.
_CALL_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\??\.\s*([A-Za-z_$][\w$]*)\s*)?\(")
# A method called on `this.<name>`.
_THIS_CALL_RE = re.compile(r"\bthis\s*\.\s*([A-Za-z_$][\w$]*)\s*\??\.\s*([A-Za-z_$][\w$]*)\s*\(")
# A call on the module itself, `require('child_process').exec(...)`, or on the
# module in parentheses, `(await import('child_process')).exec(...)`.
_CP_REQUIRE_CALL_RE = re.compile(
    rf"(?:\brequire\s*\(\s*{_CP_MODULE}\s*\)|\(\s*{_CP_LOAD}\s*\))"
    r"\s*\??\.\s*(exec|execSync|spawn|spawnSync)\s*\("
)
# A call split across two lines at its dot: the receiver ends one line and
# `.exec(cmd)` starts the next (the layout formatters give a long chain), or
# `cp.` ends one and `exec(cmd)` starts the next.
_LEADING_DOT_CALL_RE = re.compile(r"\s*\??\.\s*(exec|execSync|spawn|spawnSync)\s*\(")
_LEADING_CALL_RE = re.compile(r"\s*(exec|execSync|spawn|spawnSync)\s*\(")
_TRAILING_RECEIVER_RE = re.compile(
    rf"(?:(?<![\w$.])([A-Za-z_$][\w$]*)|\bthis\s*\.\s*([A-Za-z_$][\w$]*)"
    rf"|\brequire\s*\(\s*{_CP_MODULE}\s*\))\Z"
)


class _ChildProcessSink:
    """AAK-TAINT-001's sink in one file: `exec`, `execSync`, `spawn` or `spawnSync`
    called on `child_process`, on a name the file binds to that module (or on
    `this.<name>` it assigns the module to), on `require('child_process')`
    itself, or under a name imported from it.

    The pattern was any `exec(`, `.exec(` or `spawn(`, so a regular expression's
    `exec` (`/^\\/files\\/(.+)$/.exec(req.url)`) or a database's read as a
    child process, CRITICAL. A wrapper such as `promisify(exec)`, execa or
    cross-spawn, and process APIs outside child_process (`Bun.spawn`, node-pty,
    an SSH client's `exec`), are not followed.

    Each call's names are looked up in a set. They used to be joined into one
    alternation that every position of every line tried in turn, so 10,000
    bound names took 37 times as long as 1,000.

    `names` maps each name bound to a method to the method, so a call under a
    renamed import (`const { spawnSync: run }`) is read as the method it is.
    """

    def __init__(self, receivers: frozenset[str], names: dict[str, str], this_receivers: frozenset[str]) -> None:
        self.receivers = receivers
        self.names = names
        self.this_receivers = this_receivers

    def calls(self, line: str) -> list[tuple[int, str]]:
        """Each call on `line`, in order: the offset just past its `(` and its method."""
        found = [(m.end(), m.group(1)) for m in _CP_REQUIRE_CALL_RE.finditer(line)]
        for m in _CALL_RE.finditer(line):
            name, method = m.group(1), m.group(2)
            if method is None:
                if name in self.names:
                    found.append((m.end(), self.names[name]))
            elif method in _CP_METHODS and name in self.receivers:
                found.append((m.end(), method))
        if self.this_receivers:
            for m in _THIS_CALL_RE.finditer(line):
                if m.group(2) in _CP_METHODS and m.group(1) in self.this_receivers:
                    found.append((m.end(), m.group(2)))
        return sorted(set(found))

    def continued(self, before: str, line: str) -> tuple[int, str] | None:
        """The call `line` finishes, which the code line `before` began on a
        receiver (`cp` then `.exec(cmd)`, or `cp.` then `exec(cmd)`): the offset
        just past its `(` and its method, or None."""
        tail = before.rstrip()
        if tail.endswith("."):
            call = _LEADING_CALL_RE.match(line)
            if call is None:
                return None
            tail = tail[:-1].rstrip("?").rstrip()
        else:
            call = _LEADING_DOT_CALL_RE.match(line)
            if call is None:
                return None
        m = _TRAILING_RECEIVER_RE.search(tail)
        if m is None:
            return None
        if m.group(1) is not None:
            bound = m.group(1) in self.receivers
        elif m.group(2) is not None:
            bound = m.group(2) in self.this_receivers
        else:
            bound = True
        return (call.end(), call.group(1)) if bound else None


def _bound_names(
    source: str,
    patterns: _BindingPatterns,
    methods: frozenset[str],
    receivers: set[str],
    receiver_items: frozenset[str] = frozenset(),
) -> tuple[frozenset[str], dict[str, str], frozenset[str]]:
    """The names `source` binds to one module: those bound to the module itself
    (added to `receivers`), each name bound to one of its `methods` with the
    method it is, and the `this` properties assigned the module. An imported item
    named in `receiver_items` is an object of the module's methods, so the name
    it binds is a receiver too (`import { posix } from 'path'`)."""
    names: dict[str, str] = {}

    def take(body: str) -> None:
        for item in body.split(","):
            parts = _CP_ITEM_RE.fullmatch(item.strip())
            if parts is None:
                continue
            name, alias = parts.group(1), parts.group(2)
            if name in methods:
                names[alias or name] = name
            elif name in receiver_items or (name == "default" and alias):
                receivers.add(alias or name)

    for m in patterns.alias.finditer(source):
        receivers.add(next(g for g in m.groups() if g is not None))
    for m in patterns.named.finditer(source):
        take(next(g for g in m.groups() if g is not None))
    names.update((m.group(1), m.group(2)) for m in patterns.member.finditer(source))
    for m in _CP_DESTRUCTURE_RE.finditer(source):
        if m.group(2) in receivers:
            take(m.group(1))
    this_receivers = frozenset(m.group(1) for m in patterns.this_alias.finditer(source))
    return frozenset(receivers), names, this_receivers


def _child_process_sink(source: str) -> _ChildProcessSink:
    """The names `source` binds to child_process, and to its exec and spawn calls."""
    return _ChildProcessSink(*_bound_names(source, _CP_BINDINGS, _CP_METHODS, {"child_process"}))


# ---- AAK-TAINT-001: a call that runs a command written out in full ----
#
# The pattern arm traces nothing, so it cannot say a tool's input reaches the
# call. What it can see is a call that leaves the input no way in: one whose
# command is a string the file writes out and, for `spawn` and `spawnSync`, whose
# argument list is absent or an array of such strings. On sixteen vendors' MCP
# server repositories every one of its 43 findings was in a file that read as an
# MCP server only because it called Node's own `http` or `net` `createServer`,
# and most ran a fixed command: `spawnSync("docker", ["info"])`,
# `execSync("pnpm build", { cwd })`. Those are not reported now.
#
# A string is written out when it is quoted on one line or is a template literal
# with no `${...}`; `process.execPath`, the running Node binary, is a fixed
# program too. So is the module's own location (`import.meta.url`, `__dirname`)
# and a path built from these values alone, by `new URL` or by a function of
# `path` or `url` the file imports (`join(__dirname, "cli.js")`,
# `fileURLToPath(new URL("../dist/cli.cjs", import.meta.url))`): with those
# read as values the call does not fix, the one finding SDK 2.x's server import
# brought into two more MCP framework repositories was a build smoke test
# running `spawnSync(process.execPath, [fileURLToPath(new URL(...)), "version"])`.
# Options are not read (`{ cwd }`, `{ shell: true }`), so a fixed program fed
# the caller's text on stdin (`execSync("sh", { input: command })`) is missed,
# as the Python arm's stdin case is. Anything else, a name, a spread, a `+`, a
# call of any other function or of a path function the file defines itself,
# reads as a value the call does not fix, and the call is reported.
_BLANK_RE = re.compile(r"\s*")
_LINE_COMMENT_RE = re.compile(r"[^\n]*")
_BLOCK_COMMENT_END_RE = re.compile(r"\*/")
# A quoted string's body on one line, and a template literal's up to its end or
# its first `${`. Each alternative starts on characters no other one does, so
# the engine never has two ways to read a character.
_QUOTED_BODY_RE = {
    '"': re.compile(r'(?:[^"\\\n]|\\[^\n])*'),
    "'": re.compile(r"(?:[^'\\\n]|\\[^\n])*"),
}
_TEMPLATE_BODY_RE = re.compile(r"(?:[^`\\$]|\\[\s\S]|\$(?!\{))*")
# The running Node binary and the module's own location, which no caller sets.
_FIXED_NAME_RE = re.compile(
    r"(?:process\s*\.\s*execPath|import\s*\.\s*meta\s*\.\s*(?:url|dirname|filename)"
    r"|__dirname|__filename)(?![\w$])"
)
_NAME_RE = re.compile(r"[A-Za-z_$][\w$]*")
_NEW_URL_RE = re.compile(r"new\s+URL(?![\w$])")
# The functions of `path` and `url` that return a path built from their
# arguments alone, and `path`'s objects of them (`path.posix.join`), read from
# the file's imports with the patterns that read its child_process names.
_PATH_MODULE = r"""['"](?:node:)?(?:path(?:/posix|/win32)?|url)['"]"""
_PATH_METHODS = frozenset({"basename", "dirname", "fileURLToPath", "join", "normalize", "relative", "resolve"})
_PATH_OBJECTS = frozenset({"posix", "win32"})
_PATH_BINDINGS = _binding_patterns(_PATH_MODULE, _PATH_METHODS)
# How deep such calls may nest in one value, each reading at most this far:
# `fileURLToPath(new URL(...))` is two deep, and `join(dirname(fileURLToPath(
# import.meta.url)), "bin")` three. A value nested deeper is reported.
_PATH_CALL_DEPTH = 4
# The methods whose second argument is options or a callback, never argv.
_COMMAND_STRING_METHODS = frozenset({"exec", "execSync"})


def _run_end(pattern: re.Pattern[str], source: str, i: int) -> int:
    """Where a run of `pattern`, which may be empty, ends from `i`."""
    run = pattern.match(source, i)
    return i if run is None else run.end()


def _skip_blank(source: str, i: int) -> int:
    """`i` moved past blanks and comments; the end of `source` for an unclosed `/*`."""
    while True:
        i = _run_end(_BLANK_RE, source, i)
        if source.startswith("//", i):
            i = _run_end(_LINE_COMMENT_RE, source, i)
        elif source.startswith("/*", i):
            end = _BLOCK_COMMENT_END_RE.search(source, i + 2)
            if end is None:
                return len(source)
            i = end.end()
        else:
            return i


def _string_end(source: str, i: int) -> tuple[bool, int]:
    """Whether a string is written out at `i`, and where reading it stopped."""
    quote = source[i:i + 1]
    if quote in _QUOTED_BODY_RE:
        end = _run_end(_QUOTED_BODY_RE[quote], source, i + 1)
    elif quote == "`":
        end = _run_end(_TEMPLATE_BODY_RE, source, i + 1)
    else:
        return False, i
    if source.startswith(quote, end):
        return True, end + 1
    return False, end


class _PathNames:
    """The names one file binds to `path` and `url` and to their functions, read
    the first time a call's argument is a call."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.read: tuple[frozenset[str], dict[str, str]] | None = None

    def get(self) -> tuple[frozenset[str], dict[str, str]]:
        if self.read is None:
            receivers, names, _this = _bound_names(self.source, _PATH_BINDINGS, _PATH_METHODS, set(), _PATH_OBJECTS)
            self.read = (receivers, names)
        return self.read


def _path_call(source: str, i: int, paths: _PathNames) -> tuple[bool, int]:
    """Whether a call of a function of `path` or `url` the file imports starts
    at `i` (`join(`, `path.join(`, `path.posix.join(`), and where reading
    stopped: just past its `(`, or where it stopped being one."""
    chain: list[str] = []
    while True:
        name = _NAME_RE.match(source, i)
        if name is None:
            return False, i
        chain.append(name.group())
        i = _skip_blank(source, name.end())
        if not source.startswith(".", i):
            break
        i = _skip_blank(source, i + 1)
    if not source.startswith("(", i):
        return False, i
    receivers, names = paths.get()
    *objects, function = chain
    if objects:
        called = (
            objects[0] in receivers and function in _PATH_METHODS
            and all(item in _PATH_OBJECTS for item in objects[1:])
        )
    else:
        called = function in names
    return called, i + 1


def _fixed_value(source: str, i: int, paths: _PathNames, depth: int = 0) -> tuple[bool, int]:
    """Whether a value the call fixes starts at `i`, and where reading it stopped:
    a string written out, the Node binary or the module's location, or a path
    built from such values alone, nested at most `_PATH_CALL_DEPTH` calls deep."""
    written, end = _string_end(source, i)
    if written or end > i:
        return written, end
    name = _FIXED_NAME_RE.match(source, i)
    if name is not None:
        return True, name.end()
    if depth == _PATH_CALL_DEPTH:
        return False, i
    new_url = _NEW_URL_RE.match(source, i)
    if new_url is not None:
        i = _skip_blank(source, new_url.end())
        called = source.startswith("(", i)
        if called:
            i += 1
    else:
        called, i = _path_call(source, i, paths)
    if not called:
        return False, i
    while True:
        i = _skip_blank(source, i)
        if source.startswith(")", i):
            return True, i + 1
        fixed, i = _fixed_value(source, i, paths, depth + 1)
        if not fixed:
            return False, i
        i = _skip_blank(source, i)
        if source.startswith(",", i):
            i += 1
        elif not source.startswith(")", i):
            return False, i


def _fixed_call(source: str, start: int, method: str, paths: _PathNames) -> tuple[bool, int]:
    """Whether the call whose arguments begin at `start` runs a command written
    out in full, and where reading its arguments stopped.

    Reading stops at the first token that settles it, so it never goes past the
    command, and for `spawn` and `spawnSync` the argument list, and the token
    after them.
    """
    i = _skip_blank(source, start)
    fixed, i = _fixed_value(source, i, paths)
    if not fixed:
        return False, i
    i = _skip_blank(source, i)
    if source.startswith(")", i):
        return True, i + 1
    if not source.startswith(",", i):
        return False, i
    if method in _COMMAND_STRING_METHODS:
        return True, i + 1
    i = _skip_blank(source, i + 1)
    if source.startswith((")", "{"), i):
        return True, i + 1
    if not source.startswith("[", i):
        return False, i
    i += 1
    while True:
        i = _skip_blank(source, i)
        if source.startswith("]", i):
            break
        fixed, i = _fixed_value(source, i, paths)
        if not fixed:
            return False, i
        i = _skip_blank(source, i)
        if source.startswith(",", i):
            i += 1
        elif not source.startswith("]", i):
            return False, i
    i = _skip_blank(source, i + 1)
    return source.startswith((",", ")"), i), i + 1


class _FixedCalls:
    """Which child_process calls in one file run a command written out in full.

    Calls are judged in the order they appear, and a call whose arguments begin
    where an earlier call's reading already went (one written inside an earlier
    call's string, which the line patterns cannot tell from code) is reported
    as before, unread. No character is read for two calls, so a file of calls
    each nested in the last's arguments costs what one reading of it costs.
    """

    def __init__(self, source: str) -> None:
        self.source = source
        self.starts: list[int] = []
        offset = 0
        for chunk in source.splitlines(keepends=True):
            self.starts.append(offset)
            offset += len(chunk)
        self.read_to = 0
        self.paths = _PathNames(source)

    def all_fixed(self, line_no: int, calls: list[tuple[int, str]]) -> bool:
        """Whether every call on line `line_no` (1-based) is fixed. The first that
        is not settles the line, and the calls after it are not read."""
        base = self.starts[line_no - 1]
        for offset, method in calls:
            start = base + offset
            if start < self.read_to:
                return False
            fixed, self.read_to = _fixed_call(self.source, start, method, self.paths)
            if not fixed:
                return False
        return True


def _is_bundle(name: str, source: str) -> bool:
    """A minified file or a bundler's output, which no one wrote and no finding
    in it can point anyone at. `dist/`, `build/` and `out/` are skipped already,
    but `public/js/server.bundle.min.js` was read, and its one line gave
    AAK-TAINT-001 and -002. A file is a bundle when its name says so
    (`*.min.js` and the like), or when it is over 10 KB and either its median
    non-blank line (the longer middle one, for an even count) is over 500
    characters long or most of it is minified code: lines over 5,000
    characters, in which `(` and `;` make up at least 1%.

    The check took the mean line length, so one inlined 150 KB base64 image in
    a 190-line hand-written server averaged about 800 characters a line, and the
    file lost its `exec(cmd)` finding. The median alone would miss a bundle whose
    minifier kept the newlines inside template literals: 77 lines, median 40
    characters, 98% of its 340 KB in seven lines of code. In the 4,971 files of
    the JavaScript measurement, long lines of code ran 2.5% to 6% `(` and `;`,
    and long lines of data at most 0.2%.
    """
    if ".min." in name.lower():
        return True
    if len(source) <= 10_000:
        return False
    lines = [line for line in source.splitlines() if line.strip()]
    lengths = sorted(map(len, lines))
    if lengths and lengths[len(lengths) // 2] > 500:
        return True
    long_lines = [line for line in lines if len(line) > 5_000]
    long_size = sum(map(len, long_lines))
    if long_size * 2 <= len(source):
        return False
    punctuation = sum(line.count("(") + line.count(";") for line in long_lines)
    return punctuation * 100 >= long_size


# What a pattern-arm finding says about the arm that did not run.
_FALLBACK_TAG = "[pattern match: install agent-audit-kit[taint] for data-flow analysis]"
_UNRECOGNISED_TAG = "[pattern match: no tool registration the data-flow check recognises]"

# AAK-TAINT-001 says a tool's input reaches a shell. The pattern arm shows only
# that a file which looks like an MCP server starts a process with a value the
# call does not fix, so its finding reports one level below the data-flow arm's
# CRITICAL: still a finding to read, no longer one that fails a default build.
_PATTERN_SHELL_SEVERITY = Severity.HIGH


class _PatternShellFindings:
    """One file's AAK-TAINT-001 pattern findings, at `_PATTERN_SHELL_SEVERITY`.

    The severity is lowered once per file, on one finding, and each line's
    finding is a shallow copy of it given its own evidence, line and related
    locations; the evidence is masked as it is set. Built per line and then
    lowered, each finding was constructed twice, and a file of 27,500 such calls
    took 13% longer to scan than it did at CRITICAL: 3.80 s of CPU time against
    3.36 s. As copies it takes 3.57 s.
    """

    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.lowered: Finding | None = None

    def at(self, evidence: str, line_no: int) -> Finding:
        if self.lowered is None:
            finding = make_finding(_SUPERSEDED_RULE, self.rel_path, "")
            self.lowered = dataclasses.replace(finding, severity=_PATTERN_SHELL_SEVERITY)
        finding = copy.copy(self.lowered)
        finding.evidence = evidence
        finding.line_number = line_no
        finding.related_locations = []
        return finding


def _flows(source: str, rel_path: str, path: Path | None) -> list[_taint.Flow] | None:
    """The data-flow arm's flows for this file, or None when it did not decide
    the file. A file over the engine's caps is refused: it decided nothing,
    and the scan says so instead of reporting the file clean or pattern-matched."""
    if not _ts_flow.has_marker(source):
        return None
    try:
        flows = _taint.analyse(source, rel_path)
    except _taint.TooManyNodes as exc:
        refuse(path, str(exc))
        _taint.note("typescript", False)
        return []
    _taint.note("typescript", flows is not None)
    return flows


def _flow_evidence(flow: _taint.Flow, lines: list[str]) -> str:
    entry = flow.entry
    tool = f' tool "{entry.tool}"' if entry.tool else " tool handler"
    names = " -> ".join(flow.via) if flow.via else "its argument"
    hop = f" inside {flow.hop}()" if flow.hop else ""
    code = lines[flow.line - 1].strip()[:120] if 0 < flow.line <= len(lines) else ""
    return (
        f"{_ts_flow.framework_name(entry.framework)} {entry.shape}{tool} (line {entry.line}) "
        f"passes its argument ({names}) to {flow.sink}{hop} (line {flow.line}): {code} [data flow]"
    )


def _scan_file(
    source: str,
    rel_path: str,
    path: Path | None = None,
) -> list[Finding]:
    """Scan a single TypeScript or JavaScript file for dangerous sinks.

    The data-flow arm decides a file that registers tools it recognises. Every
    other file is pattern-scanned when it contains MCP server or tool-handler
    patterns, with the JavaScript gates for a JavaScript file.

    Args:
        source: The raw source text of the file.
        rel_path: The relative file path for reporting.
        path: The file on disk, which a refusal names.

    Returns:
        A list of findings for dangerous patterns found in the file.
    """
    is_js = Path(rel_path).suffix.lower() in _JS_SUFFIXES
    if is_js:
        is_server = bool(_JS_MCP_SERVER_RE.search(source))
        is_handler = bool(_JS_TOOL_HANDLER_RE.search(source))
    else:
        is_server = _is_mcp_server_file(source)
        is_handler = _is_tool_handler_file(source)
    flows = _flows(source, rel_path, path)
    if flows is None and not (is_server or is_handler):
        return []

    findings: list[Finding] = []
    lines = source.splitlines()

    def _code_lines() -> list[tuple[int, str]]:
        out = []
        for line_no, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            out.append((line_no, line))
        return out

    code = _code_lines()

    # Pass 1 -- the specific rule, so pass 2 knows which lines it already owns.
    owned: set[int] = set()
    if is_handler:
        for line_no, line in code:
            window = "\n".join(lines[line_no - 1: line_no + _SHELL_OPT_LOOKAHEAD_LINES])
            if _composes_shell_command(line, window):
                owned.add(line_no)
                findings.append(make_finding(
                    _ARG_OSCMD_RULE,
                    rel_path,
                    "tool handler composes a shell command at the process "
                    f"boundary (line {line_no}): {line.strip()[:120]}",
                    line_no,
                ))

    # Pass 2 -- the generic sinks. AAK-TAINT-001 is dropped where the specific
    # rule already reported: two findings on one line is the same defect twice.
    if flows is not None:
        for flow in flows:
            if flow.rule_id == _SUPERSEDED_RULE and flow.line in owned:
                continue
            findings.append(make_finding(flow.rule_id, rel_path, _flow_evidence(flow, lines), flow.line))
        return findings
    if not is_server:
        return findings
    tag = _UNRECOGNISED_TAG if _taint.available() else _FALLBACK_TAG

    cp_sink = _child_process_sink(source)
    fixed = _FixedCalls(source)
    shell_findings = _PatternShellFindings(rel_path)
    # The call each line finishes that the code line before it began. That line
    # is kept with its trailing blanks cut once: cut again for each line after it,
    # one line of 160,000 trailing blanks and as many blank lines took 10 s.
    continued: dict[int, tuple[int, str]] = {}
    before = ""
    for line_no, line in code:
        call = cp_sink.continued(before, line) if before else None
        if call is not None:
            continued[line_no] = call
        if line.strip():
            before = line.rstrip()
    for line_no, line in code:
        for pattern, rule_id, description in _DANGEROUS_SINKS:
            if is_js and rule_id in _TS_ONLY_RULES:
                continue
            if rule_id == _SUPERSEDED_RULE:
                if line_no in owned:
                    continue
                calls = cp_sink.calls(line)
                if line_no in continued:
                    calls = sorted({continued[line_no], *calls})
                if not calls or fixed.all_fixed(line_no, calls):
                    continue
            elif not pattern.search(line):
                continue
            evidence = f"{description} (line {line_no}): {line.strip()[:120]} {tag}"
            if rule_id == _SUPERSEDED_RULE:
                findings.append(shell_findings.at(evidence, line_no))
            else:
                findings.append(make_finding(rule_id, rel_path, evidence, line_no))

    return findings


# TypeScript and JavaScript, as the rules this module emits describe. Only the
# first two were read, so a JavaScript MCP server had no file read at all.
# `.mts` and `.cts`, TypeScript's module files, are TypeScript to the gates.
_SOURCE_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")


def _source_files(project_root: Path) -> Iterator[Path]:
    """Every file under the root whose name ends in one of the suffixes, in one
    walk that does not enter a skipped directory. One `rglob` per suffix walked
    the tree eight times, into `node_modules` too (2.55 s for 50,000 files;
    main, with two suffixes, 0.82 s)."""
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for name in sorted(filenames):
            if name.endswith(_SOURCE_SUFFIXES):
                yield Path(dirpath) / name


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan TypeScript and JavaScript files for dangerous sinks in tool handlers.

    With the `taint` extra, a file that registers tools the engine recognises
    is decided by data flow from the handlers' parameters. Every other file is
    pattern-matched when it contains MCP server patterns (McpServer or @tool
    in TypeScript, or createServer beside one of JavaScript's; the SDK's server
    modules, a registered tool or a CallToolRequestSchema handler in
    JavaScript). Minified
    JavaScript and one-line bundles are skipped by both arms.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned_files: set[str] = set()

    for ts_path in _source_files(project_root):
        if not ts_path.is_file():
            continue

        # Skip large files (> 1 MB)
        try:
            if ts_path.stat().st_size > 1_000_000:
                continue
            source = read_text_refusing(ts_path, 1_000_000, errors="ignore")
        except OSError:
            continue

        if ts_path.suffix.lower() in _JS_SUFFIXES and _is_bundle(ts_path.name, source):
            continue

        rel_path = relative_posix(ts_path, project_root)
        scanned_files.add(rel_path)

        findings.extend(_scan_file(source, rel_path, ts_path))

    return findings, scanned_files
