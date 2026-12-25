"""What an MCP client does with URLs and icons a server sends it.

AAK-MCP-ELICIT-003, AAK-MCP-RESLINK-001 and AAK-MCP-ICON-002, read from client
code. Each rule rests on the MCP specification text of 2025-11-25 and
2026-07-28; the sections are cited in tests/fixtures/spec_2026_results_elicitation/README.md.

* AAK-MCP-ELICIT-003. When handling a URL-mode elicitation a client "MUST NOT
  automatically pre-fetch the URL or any of its metadata" and "MUST NOT open the
  URL without explicit consent from the user" (Elicitation, Safe URL Handling).
  The handler is the TypeScript SDK's `setRequestHandler(ElicitRequestSchema, ...)`
  or `setRequestHandler("elicitation/create", ...)` (inline, or a function the
  file defines by name), or the Python SDK's `elicitation_callback=`. Inside it,
  the first call that opens or fetches the server's URL (`.url`, or a name bound
  to it) is reported when no consent call comes before it.
* AAK-MCP-RESLINK-001. A tool result may carry `resource_link` items whose `uri`
  the client "can" fetch, and servers choose those URIs (Tools, Resource Links;
  Resources, Security Considerations). Client code that, after recognising a
  resource link, passes its `uri` to an HTTP fetch or a file read with no scheme
  or allow-list check in between is reported: the server then picks what the
  client reads, `file:` paths and internal hosts included.
* AAK-MCP-ICON-002. Icon consumers MUST treat icon metadata and bytes as
  untrusted, and fetch icons without cookies or an Authorization header
  (Overview, `icons`). Client code that writes a server's icon into HTML
  (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
  `dangerouslySetInnerHTML`, Vue's `v-html`) or fetches it with credentials is
  reported. TypeScript, JavaScript and Vue only.

Every per-handler and per-link question is answered by a binary search over
positions found once per file, and Python is walked once per file (once more
per elicitation callback, over that function alone). Test files and mock
servers (`_http_routes.TEST_FILE_RE`) are not read.
"""

from __future__ import annotations

import ast
import re
from bisect import bisect_left
from dataclasses import dataclass
from pathlib import Path

from agent_audit_kit.models import Finding

from ._helpers import SOURCE_MAX_BYTES, make_finding, newline_line, parse_python, read_text_capped, refusing_overflow, walk_nodes
from ._http_routes import find_calls
from .mcp_server_results import JsFile, Positions, _callee, _keyword, _string, _template_end, source_files

CONSENT_RULE = "AAK-MCP-ELICIT-003"
LINK_RULE = "AAK-MCP-RESLINK-001"
ICON_RULE = "AAK-MCP-ICON-002"

# A call that asks the person: names that hold confirm, consent, approv or
# prompt, names starting `ask`, and a few dialog and input APIs.
_CONSENT_NAME_RE = re.compile(
    r"(?i)^(?:\w*(?:confirm|consent|approv|prompt)\w*|ask\w*|question|input"
    r"|show(?:MessageBox(?:Sync)?|WarningMessage|InformationMessage))$"
)

# ---------------------------------------------------------------------------
# TS/JS
# ---------------------------------------------------------------------------

_JS_CONSENT_RE = re.compile(
    r"(?<![\w$])(?i:[\w$]*(?:confirm|consent|approv|prompt)[\w$]*|ask[\w$]*|question"
    r"|show(?:MessageBox(?:Sync)?|WarningMessage|InformationMessage))\s*\("
)
_JS_OPEN_RE = re.compile(
    r"(?<![\w$])(open|openExternal|openUrl|openURL|openBrowser|openInBrowser)\s*\("
    r"|(?<![\w$])(exec|execFile|spawn|execSync|spawnSync)\s*\("
)
_JS_FETCH_RE = re.compile(
    r"(?<![\w$.])(fetch|axios|got|ky|request)\s*\("
    r"|(?<![\w$])((?:axios|got|ky|https?|undici)\s*\.\s*(?:get|post|head|request|stream))\s*\("
)
_JS_FILE_READ_RE = re.compile(r"(?<![\w$])(readFile|readFileSync|createReadStream)\s*\(")
_JS_OPENER_COMMAND_RE = re.compile(r"""(['"`])(?:xdg-open|open|start|explorer)\1""")
_JS_SET_HANDLER_HEAD_RE = re.compile(r"(?<![\w$])()(setRequestHandler)\s*\(")
_JS_ELICIT_SCHEMAS = frozenset({"ElicitRequestSchema"})
_JS_URL_BINDING_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[\w$.?]*?\.url\b")
_JS_URI_BINDING_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[\w$.?]*?\.uri\b")
_JS_IDENT_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)(?![\w$])")
_JS_FUNCTION_DEF_RE = re.compile(
    r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*")
_JS_DESTRUCTURED_RE = re.compile(r"\b(?:const|let|var)\s*\{([^{}]{0,300})\}\s*=")
_JS_LINK_RE = re.compile(r"""(['"`])resource_link\1""")
_JS_CHECK_RE = re.compile(
    r"""\.\s*protocol\b|\bstartsWith\s*\(\s*['"`](?:https|file|http)|/\^https"""
    r"|(?<![\w$])(?i:[\w$]*(?:allow|trusted|safe|scheme)[\w$]*"
    r"|(?:is|validate|check|assert|ensure|verify)[\w$]*(?:url|uri|host|link))\s*\("
)
_JS_CLIENT_GATE_RE = re.compile(
    r"@modelcontextprotocol/|\.\s*list(?:Tools|Prompts|Resources)\s*\(|['\"`](?:tools|prompts|resources)/list['\"`]"
)
_JS_ICON_REF_RE = re.compile(r"\.\s*icons\b|(?<![\w$.])icons?\s*(?:\?\.|\.|\[)")
_JS_HTML_SINK_RE = re.compile(
    r"\.\s*(innerHTML|outerHTML)\s*\+?=(?!=)"
    r"|(?<![\w$])(insertAdjacentHTML)\s*\(|\bdocument\s*\.\s*(write|writeln)\s*\("
    r"|(?<![\w$])(dangerouslySetInnerHTML)\s*=\s*\{"
)
_JS_ICON_FETCH_RE = re.compile(r"(?<![\w$.])(fetch|axios)\s*\(|(?<![\w$])(axios\s*\.\s*get)\s*\(")
_JS_WITH_CREDS_RE = re.compile(
    r"""\bcredentials\s*:\s*(['"`])include\1|\bwithCredentials\s*:\s*true\b"""
    r"""|(?:\b|['"])(?i:authorization)['"]?\s*:"""
)
_VUE_HTML_RE = re.compile(r"""\bv-html\s*=\s*(["'])([^"'\n]{0,2000})\1""")
_STATEMENT_END_RE = re.compile(r"[;\n]")
_VALUE_WINDOW = 2_000
_LINK_WINDOW = 2_000
_LOOKBACK = 300


def _names_bound(js: JsFile, pattern: re.Pattern[str], field: str) -> set[str]:
    """Names the file binds to `x.<field>`, directly or by destructuring `{ <field> }`."""
    names = {m.group(1) for m in js.coded(pattern)}
    for m in js.coded(_JS_DESTRUCTURED_RE):
        for item in m.group(1).split(","):
            parts = [p.strip() for p in item.split(":")]
            if parts[0] == field:
                names.add(parts[-1].split("=")[0].strip() or field)
    names.add(field)
    return {n for n in names if re.fullmatch(r"[A-Za-z_$][\w$]*", n)}


def _refs(js: JsFile, field: str, names: set[str]) -> Positions:
    """Where the file reads `x.<field>` or a name bound to it, found in one pass."""
    member = re.compile(rf"\.\s*{field}\b")
    found = js.coded(member) + [m for m in js.coded(_JS_IDENT_RE) if m.group(1) in names]
    return Positions(found)


@dataclass(frozen=True)
class _Sink:
    start: int
    name: str
    kind: str  # "opens" or "fetches" or "reads"


def _sinks(js: JsFile, refs: Positions, *patterns: tuple[re.Pattern[str], str]) -> list[_Sink]:
    """Calls whose arguments read one of `refs`, in file order."""
    out: list[_Sink] = []
    index = js.index
    for pattern, kind in patterns:
        for m in js.coded(pattern):
            if not index.in_code(m.start()):
                continue
            paren = m.end() - 1
            close = index.close.get(paren)
            if close is None or refs.first(paren, close) is None:
                continue
            name = next(g for g in m.groups() if g)
            if name in ("exec", "execFile", "spawn", "execSync", "spawnSync"):
                if _JS_OPENER_COMMAND_RE.search(js.text, paren, close) is None:
                    continue
            out.append(_Sink(m.start(), re.sub(r"\s+", "", name), kind))
    return sorted(out, key=lambda s: s.start)


def _first_sink(sinks: list[_Sink], starts: list[int], start: int, end: int) -> _Sink | None:
    i = bisect_left(starts, start)
    return sinks[i] if i < len(starts) and starts[i] < end else None


_ARROW_RE = re.compile(r"=>\s*")
_BODY_OPEN_RE = re.compile(r"[^{;]*\{")


def _definitions(js: JsFile) -> dict[str, re.Match[str]]:
    """Each name's last `function name(` or `const|let|var name =` in the file."""
    return {m.group(1) or m.group(2): m for m in js.coded(_JS_FUNCTION_DEF_RE)}


def _handler_span(js: JsFile, start: int, end: int, defined: dict[str, re.Match[str]]) -> tuple[int, int]:
    """The handler argument itself, or, for a name, the body of the function the
    file defines under it (a declaration, or an arrow or function expression)
    when that body opens within `_VALUE_WINDOW` characters of the name."""
    text, index = js.text, js.index
    d = defined.get(text[start:end])
    if d is None:
        return start, end
    if d.group(1):  # function name(...) {
        after = index.close.get(d.end() - 1)
    else:
        arrow = _ARROW_RE.search(text, d.end(), d.end() + _VALUE_WINDOW)
        paren = text.find("(", d.end(), d.end() + _VALUE_WINDOW)
        after = arrow.end() - 1 if arrow else index.close.get(paren) if paren >= 0 else None
    window = d.end() + _VALUE_WINDOW
    body = _BODY_OPEN_RE.match(text, after + 1, window) if after is not None else None
    if body is None or body.end() - 1 not in index.close:
        return start, end
    return d.start(), index.close[body.end() - 1]


def _js_consent_findings(js: JsFile, rel: str) -> list[Finding]:
    text = js.text
    handlers: list[tuple[int, int]] = []
    defined: dict[str, re.Match[str]] | None = None
    for call in find_calls(js.index, _JS_SET_HANDLER_HEAD_RE):
        args = [span for span in call.args if span[0] < span[1]]
        if len(args) < 2:
            continue
        first = text[args[0][0]:args[0][1]]
        if first in _JS_ELICIT_SCHEMAS or js.index.string_literal(*args[0]) == "elicitation/create":
            defined = _definitions(js) if defined is None else defined
            handlers.append(_handler_span(js, *args[1], defined))
    if not handlers:
        return []
    refs = _refs(js, "url", _names_bound(js, _JS_URL_BINDING_RE, "url"))
    sinks = _sinks(js, refs, (_JS_OPEN_RE, "opens"), (_JS_FETCH_RE, "fetches"))
    starts = [s.start for s in sinks]
    consent = Positions(js.coded(_JS_CONSENT_RE))
    findings: list[Finding] = []
    for start, end in sorted(set(handlers)):
        sink = _first_sink(sinks, starts, start, end)
        if sink is not None and consent.first(start, sink.start) is None:
            findings.append(_consent_finding(rel, sink.name, sink.kind, js.line(sink.start)))
    return findings


def _consent_finding(rel: str, name: str, kind: str, line: int) -> Finding:
    if kind == "opens":
        what = f"opens the URL the server sent ({name}) with no consent prompt before it"
    else:
        what = f"fetches the URL the server sent ({name}) before any consent prompt, a pre-fetch the client must not make"
    return make_finding(CONSENT_RULE, rel, f"a URL-mode elicitation handler {what}", line)


def _js_link_findings(js: JsFile, rel: str) -> list[Finding]:
    text, index = js.text, js.index
    literals = [m for m in _JS_LINK_RE.finditer(text) if index._strings.get(m.start()) == m.end() and _compared(text, m)]
    if not literals:
        return []
    refs = _refs(js, "uri", _names_bound(js, _JS_URI_BINDING_RE, "uri"))
    sinks = _sinks(js, refs, (_JS_FETCH_RE, "fetches"), (_JS_FILE_READ_RE, "reads"))
    starts = [s.start for s in sinks]
    checks = Positions(js.coded(_JS_CHECK_RE))
    findings: list[Finding] = []
    previous_end = 0
    for i, lit in enumerate(literals):
        nxt = literals[i + 1].start() if i + 1 < len(literals) else len(text)
        sink = _first_sink(sinks, starts, lit.end(), min(nxt, lit.end() + _LINK_WINDOW))
        lookback = max(previous_end, lit.start() - _LOOKBACK)
        previous_end = lit.end()
        if sink is not None and checks.first(lookback, sink.start) is None:
            findings.append(_link_finding(rel, sink.name, js.line(sink.start)))
    return findings


def _compared(text: str, m: re.Match[str]) -> bool:
    """`x.type === "resource_link"`, `case "resource_link":`, not `type: "resource_link"`."""
    before = text[max(0, m.start() - 16):m.start()].rstrip()
    after = text[m.end():m.end() + 8].lstrip()
    return before.endswith(("==", "!=", "case")) or after.startswith(("==", "!="))


def _link_finding(rel: str, name: str, line: int) -> Finding:
    return make_finding(
        LINK_RULE, rel,
        f"a resource link's uri goes to {name} with no scheme or allow-list check, so the "
        "server chooses what the client fetches or reads",
        line,
    )


def _js_icon_findings(js: JsFile, rel: str) -> list[Finding]:
    index = js.index
    icons = Positions(js.coded(_JS_ICON_REF_RE))
    if not icons.starts:
        return []
    findings: list[Finding] = []
    credentials = Positions(js.coded(_JS_WITH_CREDS_RE))
    for m in js.coded(_JS_HTML_SINK_RE):
        start, end = _sink_value(js, m)
        hit = icons.first(start, end)
        if hit is not None:
            sink = next(g for g in m.groups() if g)
            findings.append(_icon_finding(rel, f"writes a server's icon into HTML through {sink}", js.line(m.start())))
    for m in js.coded(_JS_ICON_FETCH_RE):
        paren = m.end() - 1
        spans = index.args(paren)
        if not spans or icons.first(*spans[0]) is None:
            continue
        if len(spans) > 1 and credentials.first(spans[1][0], spans[-1][1]) is not None:
            findings.append(_icon_finding(rel, "fetches a server's icon with credentials or an Authorization header",
                                          js.line(m.start())))
    return findings


def _sink_value(js: JsFile, m: re.Match[str]) -> tuple[int, int]:
    """The span an HTML sink writes: an assignment's right-hand side, a call's
    arguments, or a JSX attribute's braces."""
    text, index = js.text, js.index
    if m.group(1):
        start, limit = m.end(), min(len(text), m.end() + _VALUE_WINDOW)
        while start < limit and text[start].isspace():  # the value may start on the next line
            start += 1
        end = index._strings.get(start)
        if end is None and text.startswith("`", start):
            end = _template_end(js, start)
        if end is not None:
            return start, end
        stop = _STATEMENT_END_RE.search(text, start, start + _VALUE_WINDOW)
        return start, stop.start() if stop else min(len(text), start + _VALUE_WINDOW)
    opener = m.end() - 1
    return opener, index.close.get(opener, opener)


def _icon_finding(rel: str, what: str, line: int) -> Finding:
    return make_finding(ICON_RULE, rel, f"client code {what}", line)


def _js_findings(text: str, rel: str) -> list[Finding]:
    wanted = ("ElicitRequestSchema" in text or "elicitation/create" in text, "resource_link" in text,
              "icon" in text and _JS_CLIENT_GATE_RE.search(text) is not None)
    if not any(wanted):
        return []
    js = JsFile(text)
    found: list[Finding] = []
    if wanted[0]:
        found.extend(_js_consent_findings(js, rel))
    if wanted[1]:
        found.extend(_js_link_findings(js, rel))
    if wanted[2]:
        found.extend(_js_icon_findings(js, rel))
    return found


def _vue_findings(text: str, rel: str) -> list[Finding]:
    if "v-html" not in text or _JS_CLIENT_GATE_RE.search(text) is None:
        return []
    return [
        _icon_finding(rel, "writes a server's icon into HTML through v-html", newline_line(text, m.start()))
        for m in _VUE_HTML_RE.finditer(text) if _JS_ICON_REF_RE.search(m.group(2))
    ]


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

_PY_OPEN_CALLS = frozenset({"startfile", "launch", "openUrl", "open_new", "open_new_tab"})
_PY_SUBPROCESS_CALLS = frozenset({"run", "Popen", "call", "check_call", "check_output", "create_subprocess_exec"})
_PY_OPENER_COMMANDS = frozenset({"xdg-open", "open", "start", "explorer"})
_PY_FETCH_MODULES = frozenset({"requests", "httpx", "aiohttp", "urllib3"})
_PY_FETCH_METHODS = frozenset({"get", "post", "head", "request", "stream", "urlopen", "urlretrieve"})
_PY_CLIENT_RE = re.compile(r"(?i)client|session|http")
_PY_CHECK_RE = re.compile(r"(?i)allow|trusted|safe|scheme|valid")


def _receiver(func: ast.expr) -> str:
    return _callee(func.value) if isinstance(func, ast.Attribute) else ""


def _py_sink(call: ast.Call) -> tuple[str, str] | None:
    """What a call does with a URL: ("opens", name), ("fetches", name), ("reads", name)."""
    name, receiver = _callee(call.func), _receiver(call.func)
    if receiver == "webbrowser" or name in _PY_OPEN_CALLS:
        return "opens", f"{receiver + '.' if receiver else ''}{name}"
    if name in _PY_SUBPROCESS_CALLS and any(
        _string(n) in _PY_OPENER_COMMANDS for n in walk_nodes(call) if isinstance(n, ast.Constant)
    ):
        return "opens", f"{receiver + '.' if receiver else ''}{name}"
    if name in ("urlopen", "urlretrieve") or (
        name in _PY_FETCH_METHODS and (receiver in _PY_FETCH_MODULES or _PY_CLIENT_RE.search(receiver))
    ):
        return "fetches", f"{receiver + '.' if receiver else ''}{name}"
    if name == "open" and not receiver or name in ("read_text", "read_bytes"):
        return "reads", name
    return None


def _reads_field(call: ast.Call, field: str, names: set[str]) -> bool:
    """Whether a call's arguments read `x.<field>`, `x["<field>"]` or a name bound to one."""
    for arg in [*call.args, *(kw.value for kw in call.keywords)]:
        for n in walk_nodes(arg):
            if isinstance(n, ast.Attribute) and n.attr == field:
                return True
            if isinstance(n, ast.Subscript) and _string(n.slice) == field:
                return True
            if isinstance(n, ast.Name) and n.id in names:
                return True
    if isinstance(call.func, ast.Attribute) and call.func.attr in ("read_text", "read_bytes"):
        return any(isinstance(v, ast.Call) and _reads_field(v, field, names) for v in walk_nodes(call.func.value))
    return False


def _bound_names(nodes: list[ast.AST], field: str) -> set[str]:
    names = {field}
    for n in nodes:
        if isinstance(n, ast.Assign) and isinstance(n.value, (ast.Attribute, ast.Subscript)):
            value = n.value
            if (isinstance(value, ast.Attribute) and value.attr == field) or _string(
                getattr(value, "slice", None)) == field:
                names.update(t.id for t in n.targets if isinstance(t, ast.Name))
    return names


def _position(node: ast.AST) -> tuple[int, int]:
    return getattr(node, "lineno", 0), getattr(node, "col_offset", 0)


def _py_callback_finding(fn: ast.AST, rel: str) -> Finding | None:
    nodes = list(walk_nodes(fn))
    names = _bound_names(nodes, "url")
    calls = sorted((n for n in nodes if isinstance(n, ast.Call)), key=_position)
    for i, call in enumerate(calls):
        sink = _py_sink(call)
        if sink is None or sink[0] == "reads" or not _reads_field(call, "url", names):
            continue
        if any(_CONSENT_NAME_RE.match(_callee(c.func)) for c in calls[:i]):
            return None
        return _consent_finding(rel, sink[1], sink[0], call.lineno)
    return None


def _py_resource_link_test(test: ast.expr) -> bool:
    for n in walk_nodes(test):
        if isinstance(n, ast.Compare):
            operands = [n.left, *n.comparators]
            if any(_string(o) == "resource_link" for o in operands) and any(
                (isinstance(o, ast.Attribute) and o.attr == "type") or
                (isinstance(o, ast.Subscript) and _string(o.slice) == "type") for o in operands
            ):
                return True
        if isinstance(n, ast.Call) and _callee(n.func) == "isinstance" and len(n.args) == 2:
            if any(_callee(t) == "ResourceLink" for t in walk_nodes(n.args[1]) if isinstance(t, (ast.Name, ast.Attribute))):
                return True
    return False


def _checked(nodes: list[ast.AST]) -> bool:
    for n in nodes:
        if isinstance(n, ast.Attribute) and _PY_CHECK_RE.search(n.attr):
            return True
        if isinstance(n, ast.Name) and _PY_CHECK_RE.search(n.id):
            return True
        if isinstance(n, ast.Call) and _callee(n.func) == "startswith":
            return True
    return False


def _py_link_finding(guard: ast.expr, body: list[ast.AST], rel: str) -> Finding | None:
    nodes = [n for b in body for n in walk_nodes(b)]
    names = _bound_names(nodes, "uri")
    calls = sorted((n for n in nodes if isinstance(n, ast.Call)), key=_position)
    for call in calls:
        sink = _py_sink(call)
        if sink is None or sink[0] == "opens" or not _reads_field(call, "uri", names):
            continue
        before = [n for n in nodes if _position(n) < _position(call)]
        if _checked([*walk_nodes(guard), *before]):
            return None
        return _link_finding(rel, sink[1], call.lineno)
    return None


_EXITS = (ast.Continue, ast.Return, ast.Raise)


def _negative(test: ast.expr) -> bool:
    """`x.type != "resource_link"`, `x.type is not ...`, `not isinstance(x, ResourceLink)`."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return True
    return isinstance(test, ast.Compare) and all(isinstance(op, (ast.NotEq, ast.IsNot, ast.NotIn)) for op in test.ops)


def _guarded(node: ast.AST, covered: set[int]) -> list[tuple[ast.expr, list[ast.AST]]]:
    """The code a resource-link check guards, from one node: an `if` body, a
    comprehension's element, or the statements after `if not a link: continue`."""
    out: list[tuple[ast.expr, list[ast.AST]]] = []
    if isinstance(node, ast.If) and _py_resource_link_test(node.test) and not _negative(node.test):
        out.append((node.test, list(node.body)))
    elif isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        tests = [t for g in node.generators for t in g.ifs]
        if any(_py_resource_link_test(t) for t in tests):
            out.append((ast.BoolOp(op=ast.And(), values=tests), [node.elt]))
    for name in ("body", "orelse", "finalbody") if not out else ():
        stmts = getattr(node, name, None)
        if not isinstance(stmts, list):
            continue
        for i, stmt in enumerate(stmts):
            if (isinstance(stmt, ast.If) and stmt.body and isinstance(stmt.body[-1], _EXITS)
                    and _negative(stmt.test) and _py_resource_link_test(stmt.test)):
                out.append((stmt.test, list(stmts[i + 1:])))
                break
    for _guard, body in out:
        covered.update(id(n) for b in body for n in walk_nodes(b))
    return out


def _python_findings(text: str, path: Path, rel: str) -> list[Finding] | None:
    try:
        tree = parse_python(text, path)
    except (SyntaxError, ValueError):
        return None
    findings: list[Finding] = []
    functions: dict[str, ast.AST] = {}
    callbacks: list[ast.expr] = []
    guarded: list[tuple[ast.expr, list[ast.AST]]] = []
    covered: set[int] = set()
    for node in walk_nodes(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions[node.name] = node
        elif isinstance(node, ast.Call):
            callback = _keyword(node, "elicitation_callback")
            if callback is not None:
                callbacks.append(callback)
        if id(node) not in covered:
            guarded.extend(_guarded(node, covered))
    seen: set[int] = set()
    for callback in callbacks:
        fn = callback if isinstance(callback, ast.Lambda) else functions.get(_callee(callback))
        if fn is not None and id(fn) not in seen:
            seen.add(id(fn))
            found = _py_callback_finding(fn, rel)
            if found:
                findings.append(found)
    for guard, body in guarded:
        found = _py_link_finding(guard, body, rel)
        if found:
            findings.append(found)
    return findings


_PY_HINT_RE = re.compile(r"elicitation_callback|resource_link|ResourceLink")


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report MCP client code that opens or fetches an elicitation URL without the
    user's consent, fetches a resource link's URI with no scheme check, or writes a
    server's icon into HTML or fetches it with credentials.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path, rel, js in source_files(project_root, vue=True):
        try:
            text = read_text_capped(path, SOURCE_MAX_BYTES, errors="replace")
        except OSError:
            continue
        found: list[Finding] = []
        if rel.endswith(".vue"):
            found = _vue_findings(text, rel)
        elif js:
            found = _js_findings(text, rel)
        elif _PY_HINT_RE.search(text):
            with refusing_overflow(path):
                found = _python_findings(text, path, rel) or []
        else:
            continue
        scanned.add(rel)
        findings.extend(sorted(found, key=lambda f: (f.line_number or 0, f.rule_id, f.evidence)))
    return findings, scanned

