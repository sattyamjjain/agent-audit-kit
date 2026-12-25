"""MCP definitions where a scan can read them: tools, prompts, resources and servers,
out of saved JSON and out of Python and TypeScript/JavaScript source.

Two scanners read them besides the MCP configs `_mcp_dialects` reads:
mcp_tool_schema judges tool schemas and icons (AAK-MCP-SCHEMA-001 to -003,
AAK-MCP-ICON-001) and tool_poisoning a server's `instructions` (AAK-POISON-007 and
-008); tool_poisoning also walks MCP server source through `definition_files`
for AAK-POISON-008, which reads every string literal (`_host_identity`).

* JSON (`json_servers`): a server card (a file named `server-card.json` or
  `server_card.json`, or in the `.well-known` MCP directory, or shaped like one: a
  `serverInfo`, or `tools` beside `capabilities`, `transport`, `protocolVersion` or
  `authentication`, the test mcp_server_card applies), a saved `initialize` or
  `server/discover` answer (a JSON-RPC envelope whose `result` is shaped like a
  card), a saved `tools/list`, `prompts/list` or `resources/list` response (a file
  whose name holds `tools`, `prompts` or `resources`: the list, or its JSON-RPC
  envelope), and a `live-v1` snapshot `aak scan --live-out` wrote.
* Python (`python_definitions`): a dict literal passed as `inputSchema=`,
  `input_schema=`, `outputSchema=` or `output_schema=`, a list passed as `icons=`
  (dicts, or calls such as `Icon(src=...)`, read by their keywords), a Pydantic
  `Field(json_schema_extra={...})` on a function parameter or a class field, and the
  `instructions` of `FastMCP(...)`, `Server(...)`, `MCPServer(...)` or
  `McpServer(...)` in a file that imports `mcp` or `fastmcp`.
* TS/JS (`js_definitions`): an object or array literal under an `inputSchema`,
  `outputSchema`, `input_schema`, `output_schema` or `icons` property, quoted or
  not, and the `instructions` of `new McpServer(info, {...})` or `new Server(info,
  {...})` in a file that names an `@modelcontextprotocol/` package.

A literal is read as data: a value the source computes (a call, a name, a template
with `${...}`, a spread) is `OPAQUE`, and the rest of the literal is still read.
Each converter is iterative and visits each node once, recording the line each
object starts on, so a literal nested thousands deep costs its size. Test files,
mocks and skipped directories are not read (`_http_routes.TEST_FILE_RE`,
`kept_dirs`); a source over `SOURCE_MAX_BYTES` and a JSON file over
`CONFIG_MAX_BYTES` are not read.
"""

from __future__ import annotations

import ast
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ._helpers import CONFIG_MAX_BYTES, SOURCE_MAX_BYTES, kept_dirs, read_text_capped, relative_posix, walk_nodes
from ._http_routes import TEST_FILE_RE

if TYPE_CHECKING:
    from .mcp_server_results import JsFile


class _Opaque:
    """A value the source computes, which a static read cannot know."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "<computed>"


OPAQUE: Any = _Opaque()

#: The keys a tool's schemas sit under: the MCP spelling, then the snake case some
#: SDKs and the Anthropic tool format use.
SCHEMA_KEYS: tuple[str, ...] = ("inputSchema", "outputSchema", "input_schema", "output_schema")

# ---------------------------------------------------------------------------
# Server cards (shared with mcp_server_card, which reported on them first)
# ---------------------------------------------------------------------------

#: A file named like a server card (SEP-1649), whatever its content.
CARD_NAME_RE = re.compile(
    r"server-card\.json$|server_card\.json$|\.well-known[/\\]mcp[/\\]",
    re.IGNORECASE,
)


def looks_like_card(data: Any) -> bool:
    """Whether parsed JSON is shaped like a server card: a `serverInfo`, or `tools`
    beside one of the fields a card carries."""
    if not isinstance(data, dict):
        return False
    if "serverInfo" in data or "server_info" in data:
        return True
    # tools + at least one of the SEP-1649 sibling fields
    if "tools" in data and any(k in data for k in ("capabilities", "transport", "protocolVersion", "authentication")):
        return True
    return False


# ---------------------------------------------------------------------------
# The files
# ---------------------------------------------------------------------------

_JS_EXTS = (".ts", ".tsx", ".js", ".mjs", ".cjs", ".mts", ".cts")
_JS_TEST_NAME_RE = re.compile(r"\.(?:test|spec)\.[cm]?[jt]sx?$|\.d\.[cm]?ts$")


def definition_files(
    project_root: Path, needles: tuple[str, ...], skip: frozenset[Path] = frozenset(),
) -> Iterator[tuple[Path, str, str, str]]:
    """`(path, rel, language, text)` for each Python, TS/JS and JSON file below
    `project_root` whose text holds one of `needles`, in one walk; `language` is
    `python`, `js` or `json`. A file in `skip` (an MCP config the caller read in
    its own dialect) is left out."""
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for filename in sorted(filenames):
            if filename.endswith(".py"):
                language, cap = "python", SOURCE_MAX_BYTES
            elif filename.endswith(_JS_EXTS):
                language, cap = "js", SOURCE_MAX_BYTES
            elif filename.endswith(".json"):
                language, cap = "json", CONFIG_MAX_BYTES
            else:
                continue
            path = Path(dirpath) / filename
            if path in skip:
                continue
            rel = relative_posix(path, project_root)
            if TEST_FILE_RE.search(rel) or (language == "js" and _JS_TEST_NAME_RE.search(filename)):
                continue
            try:
                text = read_text_capped(path, cap, errors="replace")
            except OSError:
                continue
            if any(needle in text for needle in needles):
                yield path, rel, language, text


# ---------------------------------------------------------------------------
# JSON documents
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ServerDefinitions:
    """What one JSON document says about one server.

    Attributes:
        name: The server's name, "" when the document gives none.
        tools, prompts, resources: The lists as written ([] when absent).
        icons: The server's own icons (`serverInfo.icons` and a top-level `icons`).
        instructions: The server's `instructions`, when a string.
        source: What the document is, for evidence ("server card", ...).
    """

    name: str
    tools: list[Any]
    prompts: list[Any]
    resources: list[Any]
    icons: list[Any]
    instructions: str | None
    source: str


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _server_icons(*holders: Any) -> list[Any]:
    icons: list[Any] = []
    for holder in holders:
        if isinstance(holder, dict):
            icons.extend(_as_list(holder.get("icons")))
    return icons


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def json_servers(rel: str, data: Any) -> list[ServerDefinitions]:
    """The servers a parsed JSON file describes, by the shapes the module docstring
    lists; [] for any other JSON."""
    if not isinstance(data, dict):
        return []
    if data.get("schemaVersion") == "live-v1" and isinstance(data.get("servers"), list):
        out: list[ServerDefinitions] = []
        for server in data["servers"]:
            if isinstance(server, dict):
                out.append(ServerDefinitions(
                    str(server.get("name") or ""), _as_list(server.get("tools")), _as_list(server.get("prompts")),
                    _as_list(server.get("resources")), _server_icons(server.get("serverInfo")),
                    _text(server.get("instructions")), "live-v1 snapshot",
                ))
        return out
    result = data.get("result")
    doc = result if isinstance(result, dict) and "jsonrpc" in data else data
    if CARD_NAME_RE.search(rel) or looks_like_card(doc):
        info = doc.get("serverInfo") if isinstance(doc.get("serverInfo"), dict) else doc.get("server_info")
        name = info.get("name") if isinstance(info, dict) else doc.get("name")
        return [ServerDefinitions(
            name if isinstance(name, str) else "", _as_list(doc.get("tools")), _as_list(doc.get("prompts")),
            _as_list(doc.get("resources")), _server_icons(doc, info), _text(doc.get("instructions")),
            "server card" if doc is data else "saved server answer",
        )]
    lowered = rel.rsplit("/", 1)[-1].lower()
    lists = {key: _as_list(doc.get(key)) if key in lowered else [] for key in ("tools", "prompts", "resources")}
    if not any(lists.values()):
        return []
    server = data.get("server")
    return [ServerDefinitions(
        server if isinstance(server, str) else "", lists["tools"], lists["prompts"], lists["resources"], [], None,
        "saved list response",
    )]


# ---------------------------------------------------------------------------
# Definitions in source
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SourceDefinition:
    """One definition a source file writes as a literal.

    Attributes:
        kind: `schema` (a tool schema), `icons` (an icon list), `header` (a
            Pydantic `Field` whose `json_schema_extra` is `value`) or `instructions`.
        key: The keyword or property it was given under (`inputSchema`), the
            parameter's name for a `header`, `instructions`.
        value: The literal as data (`OPAQUE` where computed); the text for
            `instructions`.
        line: The line the value starts on.
        subject: What it belongs to, for evidence (`Tool('get_weather')`, `tool
            'get_weather'`), "" when the source does not say.
        description: A `header` field's `description`.
    """

    kind: str
    key: str
    value: Any
    line: int
    subject: str = ""
    description: str = ""


# ---- Python -------------------------------------------------------------------

_PY_SCHEMA_KWARGS = frozenset(SCHEMA_KEYS)
_PY_SERVER_CALLS = frozenset({"FastMCP", "Server", "MCPServer", "McpServer"})
_PY_MCP_MODULES = ("mcp", "fastmcp")


def _callee(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def py_literal(node: ast.AST, lines: dict[int, int], calls_as_dicts: bool = False) -> Any:
    """A Python literal as data: dicts (string keys only; a later duplicate key
    wins, as Python's own), lists and tuples as lists, constants; anything else is
    `OPAQUE`. With `calls_as_dicts`, a call reads as the dict of its keywords
    (`Icon(src=...)`). Each dict's line goes into `lines` by `id`."""
    root: list[Any] = [None]
    stack: list[tuple[ast.AST, Any, Any]] = [(node, root, 0)]
    while stack:
        current, holder, slot = stack.pop()
        if isinstance(current, ast.Dict) or (calls_as_dicts and isinstance(current, ast.Call)):
            pairs: dict[str, ast.AST] = {}
            if isinstance(current, ast.Dict):
                for key, value in zip(current.keys, current.values):
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        pairs[key.value] = value
            else:
                pairs = {kw.arg: kw.value for kw in current.keywords if kw.arg}
            obj: dict[str, Any] = dict.fromkeys(pairs)
            lines[id(obj)] = getattr(current, "lineno", 0)
            for key_text, child in pairs.items():
                stack.append((child, obj, key_text))
            holder[slot] = obj
        elif isinstance(current, (ast.List, ast.Tuple)):
            items: list[Any] = [None] * len(current.elts)
            for i, element in enumerate(current.elts):
                stack.append((element, items, i))
            holder[slot] = items
        elif isinstance(current, ast.Constant) and isinstance(current.value, (str, int, float, bool, type(None))):
            holder[slot] = current.value
        elif (isinstance(current, ast.UnaryOp) and isinstance(current.op, ast.USub)
              and isinstance(current.operand, ast.Constant) and isinstance(current.operand.value, (int, float))):
            holder[slot] = -current.operand.value
        else:
            holder[slot] = OPAQUE
    return root[0]


def _py_constants(tree: ast.Module) -> dict[str, ast.expr]:
    """Module-level names bound once to an expression (`INSTRUCTIONS = "..."`)."""
    found: dict[str, ast.expr] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            found[stmt.targets[0].id] = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            found[stmt.target.id] = stmt.value
    return found


def py_text(node: ast.expr | None, constants: dict[str, ast.expr]) -> str | None:
    """The text of a string the source fixes: a literal, a `+` join of literals, a
    module-level name bound to one, or `dedent(...)` of one; None for anything the
    program computes (an f-string, a call, a name bound elsewhere)."""
    parts: list[str] = []
    pending: list[ast.expr | None] = [node]
    followed: set[str] = set()
    while pending:
        current = pending.pop()
        if isinstance(current, ast.Constant) and isinstance(current.value, str):
            parts.append(current.value)
        elif isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
            pending.extend((current.right, current.left))
        elif isinstance(current, ast.Name) and current.id in constants and current.id not in followed:
            followed.add(current.id)
            pending.append(constants[current.id])
        elif (isinstance(current, ast.Call) and _callee(current.func) == "dedent" and len(current.args) == 1
              and not current.keywords):
            pending.append(current.args[0])
        else:
            return None
    return "".join(parts)


def _imports_mcp(tree: ast.Module) -> bool:
    for node in walk_nodes(tree):
        if isinstance(node, ast.Import):
            if any(alias.name.split(".")[0] in _PY_MCP_MODULES for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] in _PY_MCP_MODULES:
            return True
    return False


def _py_subject(call: ast.Call) -> str:
    name: str | None = None
    for kw in call.keywords:
        if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            name = kw.value.value
    if name is None and call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        name = call.args[0].value
    callee = _callee(call.func) or "call"
    return f"{callee}({name!r})" if name is not None else f"{callee}(...)"


def _is_field(func: ast.expr) -> bool:
    return _callee(func) == "Field"


def _field_owners(tree: ast.Module) -> dict[int, str]:
    """Each Pydantic `Field(...)` call's parameter or field name, by `id`: in a
    function's parameter annotations and defaults, and in a class body's
    annotated or plain assignments."""
    owners: dict[int, str] = {}

    def claim(name: str, subtree: ast.AST | None) -> None:
        if subtree is None:
            return
        for node in walk_nodes(subtree):
            if isinstance(node, ast.Call) and _is_field(node.func):
                owners.setdefault(id(node), name)

    for node in walk_nodes(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            positional = [*args.posonlyargs, *args.args]
            for arg in [*positional, *args.kwonlyargs]:
                claim(arg.arg, arg.annotation)
            for arg, default in zip(positional[len(positional) - len(args.defaults):], args.defaults):
                claim(arg.arg, default)
            for arg, kw_default in zip(args.kwonlyargs, args.kw_defaults):
                claim(arg.arg, kw_default)
        elif isinstance(node, ast.ClassDef):
            for stmt in node.body:
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    claim(stmt.target.id, stmt.annotation)
                    claim(stmt.target.id, stmt.value)
                elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    claim(stmt.targets[0].id, stmt.value)
    return owners


def python_definitions(tree: ast.Module, lines: dict[int, int]) -> list[SourceDefinition]:
    """The definitions a parsed Python file writes, in source order; each dict's line
    goes into `lines`."""
    found: list[SourceDefinition] = []
    owners: dict[int, str] | None = None
    server_file: bool | None = None
    constants: dict[str, ast.expr] | None = None
    for node in walk_nodes(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = _callee(node.func)
        for kw in node.keywords:
            if kw.arg in _PY_SCHEMA_KWARGS and isinstance(kw.value, ast.Dict):
                found.append(SourceDefinition("schema", kw.arg, py_literal(kw.value, lines), kw.value.lineno,
                                              _py_subject(node)))
            elif kw.arg == "icons" and isinstance(kw.value, (ast.List, ast.Tuple)):
                found.append(SourceDefinition("icons", "icons", py_literal(kw.value, lines, calls_as_dicts=True),
                                              kw.value.lineno, _py_subject(node)))
            elif kw.arg == "json_schema_extra" and callee == "Field" and isinstance(kw.value, ast.Dict):
                if owners is None:
                    owners = _field_owners(tree)
                description = next((k.value.value for k in node.keywords if k.arg == "description"
                                    and isinstance(k.value, ast.Constant) and isinstance(k.value.value, str)), "")
                found.append(SourceDefinition("header", owners.get(id(node), ""), py_literal(kw.value, lines),
                                              kw.value.lineno, "", description))
        if callee in _PY_SERVER_CALLS:
            value = next((kw.value for kw in node.keywords if kw.arg == "instructions"), None)
            if value is None and callee == "FastMCP" and len(node.args) > 1:
                value = node.args[1]
            if value is None:
                continue
            if server_file is None:
                server_file = _imports_mcp(tree)
            if not server_file:
                continue
            if constants is None:
                constants = _py_constants(tree)
            text = py_text(value, constants)
            if text is not None:
                found.append(SourceDefinition("instructions", "instructions", text, value.lineno, _py_subject(node)))
    found.sort(key=lambda d: d.line)
    return found


# ---- TS/JS --------------------------------------------------------------------

_JS_DEF_RE = re.compile(
    r"(?<![\w$.'\"])(inputSchema|outputSchema|input_schema|output_schema|icons)\s*:(?!:)"
    r"|([\"'])(inputSchema|outputSchema|input_schema|output_schema|icons)\2\s*:(?!:)"
)
_JS_ITEM_PIECE_RE = re.compile(r"""[,{(\[\"'`/]""")
_JS_NUMBER_RE = re.compile(r"-?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")
_JS_ESCAPE_RE = re.compile(r"\\(u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", re.DOTALL)
_JS_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
_JS_NAME_RE = re.compile(
    r"\b(registerTool|registerPrompt|registerResource|tool|prompt|resource)\s*\(\s*([\"'`])([^\"'`\n]{1,100})\2"
    r"|(?<![\w$.])name\s*:\s*([\"'`])([^\"'`\n]{1,100})\4"
)
#: How far before a definition its name is looked for.
JS_NAME_REACH = 600
_JS_NEW_SERVER_RE = re.compile(r"\bnew\s+(McpServer|Server)\s*\(")
_JS_SHORTHAND_INSTRUCTIONS_RE = re.compile(r"(?<![\w$.])instructions(?=\s*[,}])")
_OBJECT = object()
_ARRAY = object()


def _js_unescape(raw: str) -> str:
    def one(match: re.Match[str]) -> str:
        body = match.group(1)
        if body.startswith("u{"):
            code = int(body[2:-1], 16)
            return chr(code) if code <= 0x10FFFF else ""
        if body[0] in "ux" and len(body) > 1:
            return chr(int(body[1:], 16))
        return _JS_SIMPLE_ESCAPES.get(body, body if body != "\n" else "")

    return _JS_ESCAPE_RE.sub(one, raw) if "\\" in raw else raw


def _js_items(js: JsFile, bracket: int) -> list[tuple[int, int]]:
    """Spans of the top-level elements of the array literal at `bracket`, trimmed;
    nested brackets are stepped over by their partners."""
    from .mcp_server_results import _template_end, _trim

    text, index = js.text, js.index
    close = index.close.get(bracket)
    if close is None or text[bracket] != "[":
        return []
    spans: list[tuple[int, int]] = []
    start = pos = bracket + 1
    while pos < close:
        m = _JS_ITEM_PIECE_RE.search(text, pos, close)
        if m is None:
            break
        at, tok = m.start(), m.group()
        if at in index._strings:
            pos = index._strings[at]
        elif tok == "`" and js.opens_mask(at):
            pos = _template_end(js, at) or js.skip_masked(at)
        elif not index.in_code(at) or tok == "/":
            pos = js.skip_masked(at)
        elif tok in "{([":
            pos = index.close.get(at, close - 1) + 1
        else:
            spans.append(_trim(text, start, at))
            start = pos = at + 1
    tail = _trim(text, start, close)
    if tail[0] < tail[1]:
        spans.append(tail)
    return spans


def _js_leaf(js: JsFile, start: int, end: int) -> Any:
    from .mcp_server_results import _HOLE

    text, index = js.text, js.index
    if start >= end:
        return OPAQUE
    first = text[start]
    if first in "{[":
        if index.close.get(start) is None or not index.in_code(start):
            return OPAQUE
        return _OBJECT if first == "{" else _ARRAY
    if first in "\"'":
        return _js_unescape(text[start + 1:end - 1]) if index._strings.get(start) == end else OPAQUE
    if first == "`":
        parts = js.string_parts(start, end)
        if parts is not None and not parts[1] and _HOLE not in parts[0]:
            return _js_unescape(parts[0])
        return OPAQUE
    word = text[start:end]
    if word in ("true", "false"):
        return word == "true"
    if word == "null":
        return None
    if _JS_NUMBER_RE.fullmatch(word):
        return float(word) if any(c in word for c in ".eE") else int(word)
    return OPAQUE


def js_literal(js: JsFile, start: int, end: int, lines: dict[int, int]) -> Any:
    """The object or array literal spanning `start:end` as data, read as
    `py_literal` reads Python's; each object's line goes into `lines`."""
    root: list[Any] = [None]
    stack: list[tuple[int, int, Any, Any]] = [(start, end, root, 0)]
    while stack:
        s, e, holder, slot = stack.pop()
        leaf = _js_leaf(js, s, e)
        if leaf is _OBJECT:
            props = {key: span for key, span in js.props(s).items() if key != "..."}
            obj: dict[str, Any] = dict.fromkeys(props)
            lines[id(obj)] = js.line(s)
            for key, (vs, ve) in props.items():
                stack.append((vs, ve, obj, key))
            holder[slot] = obj
        elif leaf is _ARRAY:
            spans = _js_items(js, s)
            items: list[Any] = [None] * len(spans)
            for i, (vs, ve) in enumerate(spans):
                stack.append((vs, ve, items, i))
            holder[slot] = items
        else:
            holder[slot] = leaf
    return root[0]


def _js_subject(js: JsFile, names: list[re.Match[str]], starts: list[int], at: int) -> str:
    """The name written nearest before `at`, within `JS_NAME_REACH` characters."""
    from bisect import bisect_left

    i = bisect_left(starts, at) - 1
    if i < 0 or at - starts[i] > JS_NAME_REACH:
        return ""
    m = names[i]
    if m.group(1):
        kind = m.group(1).replace("register", "").lower()
        return f"{kind} {m.group(3)!r}"
    return repr(m.group(5))


def js_definitions(text: str, lines: dict[int, int], instructions: bool = False) -> list[SourceDefinition]:
    """The schema and icon literals a TS/JS file writes (with `instructions`, the
    server instructions instead), in source order; each object's line goes into
    `lines`."""
    from .mcp_server_results import JsFile

    js = JsFile(text)
    if instructions:
        return _js_instructions(js) if "@modelcontextprotocol/" in text else []
    names: list[re.Match[str]] | None = None
    starts: list[int] = []
    found: list[SourceDefinition] = []
    consumed = 0
    index = js.index
    for m in _JS_DEF_RE.finditer(text):
        if m.start() < consumed:
            continue
        quoted = m.group(2) is not None
        if quoted and index._strings.get(m.start()) != m.start() + len(m.group(3)) + 2:
            continue
        if not quoted and not index.in_code(m.start()):
            continue
        key = m.group(3) if quoted else m.group(1)
        value = m.end()
        while value < len(text) and text[value].isspace():
            value += 1
        close = index.close.get(value)
        if close is None or text[value] != ("[" if key == "icons" else "{") or not index.in_code(value):
            continue
        consumed = close + 1
        if names is None:
            names = [n for n in _JS_NAME_RE.finditer(text) if index.in_code(n.start())]
            starts = [n.start() for n in names]
        kind = "icons" if key == "icons" else "schema"
        found.append(SourceDefinition(kind, key, js_literal(js, value, close + 1, lines), js.line(value),
                                      _js_subject(js, names, starts, m.start())))
    return found


def _js_instructions(js: JsFile) -> list[SourceDefinition]:
    """`instructions` in the options of `new McpServer(info, {...})` or `new Server(info, {...})`."""
    text, index = js.text, js.index
    found: list[SourceDefinition] = []
    for m in _JS_NEW_SERVER_RE.finditer(text):
        paren = m.end() - 1
        if not index.in_code(m.start()):
            continue
        args = index.args(paren)
        if not args or len(args) < 2 or text[args[1][0]:args[1][0] + 1] != "{":
            continue
        brace = args[1][0]
        props = js.props(brace)
        span = props.get("instructions")
        value: str | None = None
        if span is not None:
            value = _js_string(js, span[0], span[1], brace)
        else:
            close = index.close.get(brace, brace)
            shorthand = _JS_SHORTHAND_INSTRUCTIONS_RE.search(text, brace + 1, close + 1)
            if shorthand is not None and index.in_code(shorthand.start()):
                span = (shorthand.start(), shorthand.end())
                value = _js_string(js, span[0], span[1], brace)
        if value is not None and span is not None:
            found.append(SourceDefinition("instructions", "instructions", value, js.line(span[0]),
                                          f"{m.group(1)}(...)"))
    return found


def _js_string(js: JsFile, start: int, end: int, before: int) -> str | None:
    """The text of a string or template literal without `${...}` at `start:end`, or of
    the one the nearest `const`, `let` or `var` before `before` binds to the name there."""
    leaf = _js_leaf(js, start, end)
    if isinstance(leaf, str):
        return leaf
    name = js.text[start:end]
    if re.fullmatch(r"[A-Za-z_$][\w$]*", name):
        bound = js.bound_string(name, before)
        if bound is not None:
            value = _js_leaf(js, bound[0], bound[1])
            return value if isinstance(value, str) else None
    return None


__all__ = [
    "CARD_NAME_RE",
    "OPAQUE",
    "SCHEMA_KEYS",
    "ServerDefinitions",
    "SourceDefinition",
    "definition_files",
    "js_definitions",
    "js_literal",
    "json_servers",
    "looks_like_card",
    "py_literal",
    "py_text",
    "python_definitions",
]
