"""Decisions made on values a peer or a model chose: self-reported clientInfo and
serverInfo, and `Mcp-Param-*` headers.

AAK-MCP-META-001, AAK-MCP-META-002 and AAK-MCP-PARAM-HEADER-AUTHZ-001, read from
Python and TypeScript/JavaScript code, nginx configs and Envoy, Gateway API and
Istio YAML. Each rule rests on the specification text cited in
tests/fixtures/mcp_spec_2026/README.md.

* AAK-MCP-META-001. `io.modelcontextprotocol/clientInfo` (2026-07-28; the
  `initialize` request's `clientInfo` before it) is "self-reported by the sender
  and ... not verified", and implementations "SHOULD NOT rely on them for
  security decisions" (Overview, `_meta`). Server code that compares it with a
  fixed value and, on the result, raises, returns early or with a fixed answer,
  or sets a value naming access (allow, trust, admin, role, scope, approve,
  confirm) is reported.
* AAK-MCP-META-002. The same for `io.modelcontextprotocol/serverInfo` (the
  `initialize` result's `serverInfo`) in client or host code, where the branch
  grants: it sets such a value, calls a function that grants, or returns true.
* AAK-MCP-PARAM-HEADER-AUTHZ-001. An `Mcp-Param-{Name}` header mirrors a tool
  argument the model chose (Streamable HTTP, Custom Headers from Tool
  Parameters). Code or gateway config that decides access on one (as above),
  looks a backend up by it, passes it to a routing or access call, or sends the
  request to a URL built from it is reported. A comparison with the request body
  or a token claim is not: that is the validation the specification asks for.

A comparison counts only against a literal, a literal collection, or a name in
capitals or one that names an allow-list, so a header checked against the body
or a version gate (`<`, `>`) is not read as a decision. Python is parsed once and
walked once (`mcp_auth_2026.py_scopes`); whether an expression reads a value, or
holds such a comparison, is decided once per node. TS/JS is indexed once
(`mcp_server_results.JsFile`) and each question about an `if`, a binding or a
call is a binary search over positions found once per file, inside a fixed
window. Test files and mocks (`_http_routes.TEST_FILE_RE`) are not read.
"""

from __future__ import annotations

import ast
import re
from bisect import bisect_left
from functools import partial
from pathlib import Path
from typing import Callable

from agent_audit_kit.models import Finding

from ._helpers import make_finding, parse_python, refusing_overflow
from .mcp_auth_2026 import (
    Reads,
    assigned_value,
    first_at,
    js_bindings,
    js_name_refs,
    placed_nodes,
    target_names,
    project_files,
    py_fetch_url,
    py_scopes,
    read_source,
    statement_end,
)
from .mcp_server_results import JsFile, Positions, _callee, _string

CLIENT_INFO_RULE = "AAK-MCP-META-001"
SERVER_INFO_RULE = "AAK-MCP-META-002"
PARAM_HEADER_RULE = "AAK-MCP-PARAM-HEADER-AUTHZ-001"

KINDS = ("client", "server", "param")
_RULE_OF = {"client": CLIENT_INFO_RULE, "server": SERVER_INFO_RULE, "param": PARAM_HEADER_RULE}

#: How far a TS/JS `if` consequence or a statement is read when it has no braces.
JS_STATEMENT_WINDOW = 2_000
#: How far a TS/JS property or assignment value is read.
JS_VALUE_WINDOW = 300
#: How many `&&` / `||` clauses of one TS/JS `if` test are read.
JS_CLAUSES = 64
#: The longest condition shown in evidence.
_SHOWN = 120

_CLIENT_KEYS = frozenset({"io.modelcontextprotocol/clientInfo", "clientInfo"})
_SERVER_KEYS = frozenset({"io.modelcontextprotocol/serverInfo", "serverInfo"})
_CLIENT_ATTRS = frozenset({"clientInfo", "client_info"})
_SERVER_ATTRS = frozenset({"serverInfo", "server_info"})
_PARAM_HEADER_RE = re.compile(r"(?i)^(?:mcp-param-|http_mcp_param_)")
_HEADER_MAPS = frozenset({"headers", "META", "request_headers"})
_HEADER_GETTERS = frozenset({"get_header", "getheader", "header"})

#: A name that says it grants or withholds access.
_GRANT_RE = re.compile(
    r"allow|trust|admin|privileg|elevat|bypass|confirm|approv|grant|permi[st]|superuser|sudo|unrestrict"
    r"|first_?party|full_?access|(?:^|_)(?:roles?|scopes?)(?:_|$)"
)
_DENY_RE = re.compile(r"deny|denied|forbid|unauthori[sz]|refus|reject|error|block|not_?allowed")
_GRANT_CALL_RE = re.compile(r"^_?(?:grant|elevat|approv|allow|trust|permit|auto_?approv|skip_?confirm|mark_?trusted"
                            r"|set_?roles?|add_?roles?)")
#: A name that holds an allow-list or other fixed set, compared against.
_FIXED_NAME_RE = re.compile(r"(?i)allow|trust|permit|admin|internal|known|approved")
_ROUTE_MAP_RE = re.compile(
    r"upstream|backend|route|target|tenant|shard|cluster|region|endpoint|host|server|database|(?:^|_)dbs?(?:_|$)"
)
_ROUTE_CALL_RE = re.compile(r"route|proxy|forward|upstream|backend|select|authori[sz]|access|permit|allow")
_EQUALITY = (ast.Eq, ast.NotEq, ast.In, ast.NotIn, ast.Is, ast.IsNot)


def snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower()


def grant_name(name: str | None) -> bool:
    return bool(name) and _GRANT_RE.search(snake(str(name))) is not None


def _decision_name(name: str) -> bool:
    flat = snake(name)
    return _GRANT_RE.search(flat) is not None or _DENY_RE.search(flat) is not None


def _fixed_name(name: str) -> bool:
    letters = [c for c in name if c.isalpha()]
    return (bool(letters) and name.upper() == name) or _FIXED_NAME_RE.search(name) is not None


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------


def _name_of(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _callee(node.func)
    return ""


def _py_source(node: ast.AST) -> str | None:
    """The kind of self-reported or model-chosen value `node` reads directly."""
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
        if node.attr in _CLIENT_ATTRS:
            return "client"
        if node.attr in _SERVER_ATTRS:
            return "server"
        return None
    key: str | None = None
    base: ast.AST | None = None
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
        key, base = _string(node.slice), node.value
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
        key = _string(node.args[0])
        if node.func.attr in _HEADER_GETTERS:
            return "param" if key is not None and _PARAM_HEADER_RE.match(key) else None
        if node.func.attr in ("get", "getlist", "get_all", "getone"):
            base = node.func.value
    if key is None:
        return None
    if key in _CLIENT_KEYS:
        return "client"
    if key in _SERVER_KEYS:
        return "server"
    if _PARAM_HEADER_RE.match(key) and _name_of(base) in _HEADER_MAPS:
        return "param"
    return None


def _fixed(node: ast.AST) -> bool:
    """A value a comparison is a decision against: a literal (not None), a literal
    collection, or a name in capitals or that names an allow-list."""
    if isinstance(node, ast.Constant):
        return node.value is not None
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(isinstance(e, ast.Constant) for e in node.elts)
    if isinstance(node, ast.Dict):
        return True
    if isinstance(node, (ast.Name, ast.Attribute)):
        return _fixed_name(_name_of(node))
    return False


class _PyKind:
    """What one function reads of one kind, decided once per node."""

    def __init__(self, kind: str) -> None:
        self.kind = kind
        self.bound: set[str] = set()
        self.direct = Reads(lambda n: _py_source(n) == kind)
        self.reads = Reads(lambda n: _py_source(n) == kind or (isinstance(n, ast.Name) and n.id in self.bound))
        self.decides = Reads(self._decision)

    def _decision(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Compare):
            if not all(isinstance(op, _EQUALITY) for op in node.ops) or not self.reads(node):
                return False
            others = [o for o in (node.left, *node.comparators) if not self.reads(o)]
            return bool(others) and all(_fixed(o) for o in others)
        if isinstance(node, ast.Call):
            name = _callee(node.func)
            if name in ("startswith", "endswith") and isinstance(node.func, ast.Attribute):
                return self.reads(node.func.value) and bool(node.args) and all(_fixed(a) for a in node.args)
            if name in ("match", "fullmatch", "search"):
                args = list(node.args)
                if isinstance(node.func, ast.Attribute) and _fixed(node.func.value):
                    return any(self.reads(a) for a in args)
                return any(self.reads(a) for a in args) and any(_fixed(a) for a in args)
        return False


def _assigned_names(node: ast.AST) -> list[str]:
    targets: list[ast.AST] = []
    if isinstance(node, ast.Assign):
        targets = list(node.targets)
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
        targets = [node.target]
    out: list[str] = []
    for t in targets:
        if isinstance(t, (ast.Name, ast.Attribute)):
            out.append(_name_of(t))
        elif isinstance(t, ast.Subscript) and _string(t.slice) is not None:
            out.append(str(_string(t.slice)))
    return out


def _outcome(stmts: list[ast.stmt], grant_only: bool) -> str | None:
    """What a branch does with the decision, read from its own statements."""
    for stmt in stmts:
        if isinstance(stmt, ast.Raise):
            if not grant_only:
                return "raises"
        elif isinstance(stmt, ast.Return):
            value = stmt.value.value if isinstance(stmt.value, ast.Await) else stmt.value
            if isinstance(value, ast.Constant) and value.value is True:
                return "returns True"
            name = _name_of(value)
            if grant_only:
                if name and grant_name(name):
                    return f"returns `{name}`"
                continue
            if value is None:
                return "returns early"
            if isinstance(value, ast.Constant):
                return "returns a fixed answer"
            if name and _decision_name(name):
                return f"returns `{name}`"
            if isinstance(value, ast.Dict) and any(_string(k) in ("error", "isError") for k in value.keys if k):
                return "returns an error"
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            for name in _assigned_names(stmt):
                if grant_name(name):
                    return f"sets `{name}`"
        elif isinstance(stmt, ast.Expr):
            call = stmt.value.value if isinstance(stmt.value, ast.Await) else stmt.value
            if isinstance(call, ast.Call):
                name = _callee(call.func)
                if _GRANT_CALL_RE.match(snake(name)):
                    return f"calls `{name}`"
                for kw in call.keywords:
                    if grant_name(kw.arg):
                        return f"passes `{kw.arg}`"
    return None


def _shorten(segment: str) -> str:
    segment = " ".join(segment.split())
    return segment if len(segment) <= _SHOWN else segment[:_SHOWN - 3] + "..."


_MODEL_CHOSE = ("the header mirrors a tool argument the model chose, so a model steered by injected text "
                "chooses it too")


class _Found:
    """One finding per rule and line, its evidence built only for a new one."""

    def __init__(self, rel: str, text: str) -> None:
        self.rel = rel
        self.text = text
        self.items: dict[tuple[str, int], Finding] = {}
        self._line_starts: list[int] | None = None

    def py_snippet(self, node: ast.AST) -> str:
        """The start of `node`'s source on its first line, at most `_SHOWN` characters."""
        lineno, col = getattr(node, "lineno", 0), getattr(node, "col_offset", 0)
        if self._line_starts is None:
            self._line_starts = [0] + [m.end() for m in re.finditer(r"\r\n|\n|\r", self.text)]
        if not 0 < lineno <= len(self._line_starts):
            return ""
        start = self._line_starts[lineno - 1]
        end = self._line_starts[lineno] if lineno < len(self._line_starts) else len(self.text)
        stop = col + 4 * _SHOWN
        if getattr(node, "end_lineno", None) == lineno:
            stop = min(stop, getattr(node, "end_col_offset", stop) or stop)
        line = self.text[start:end].encode("utf-8", "replace")[col:stop]
        return _shorten(line.decode("utf-8", "ignore"))

    def js_snippet(self, start: int, end: int) -> str:
        return _shorten(self.text[start:min(end, start + 4 * _SHOWN)])

    def _add(self, kind: str, line: int, evidence: Callable[[], str]) -> None:
        if (kind, line) not in self.items:
            self.items[(kind, line)] = make_finding(_RULE_OF[kind], self.rel, evidence(), line)

    def decision(self, kind: str, line: int, condition: Callable[[], str], outcome: str) -> None:
        """A branch or a value decided on `kind`; `outcome` says what follows ("raises")."""
        self._add(kind, line, lambda: self._decision_text(kind, condition(), outcome))

    def _decision_text(self, kind: str, condition: str, outcome: str) -> str:
        shown = f" (`{condition}`)" if condition else ""
        if kind == "client":
            evidence = (f"server code decides on the client's self-reported clientInfo{shown}: on the result it "
                        f"{outcome}, but any client can send any name")
        elif kind == "server":
            evidence = (f"client code trusts the server's self-reported serverInfo{shown}: on the result it "
                        f"{outcome}, but any server can send any name")
        else:
            evidence = (f"code decides access on an Mcp-Param header{shown}: on the result it {outcome}, but "
                        f"{_MODEL_CHOSE}")
        return evidence

    def route(self, line: int, snippet: Callable[[], str], how: str) -> None:
        """An Mcp-Param header that picks a destination; `how` says how ("looks up `upstreams` by it")."""
        def text() -> str:
            shown = snippet()
            shown = f" (`{shown}`)" if shown else ""
            return f"code routes on an Mcp-Param header{shown}: it {how}, but {_MODEL_CHOSE}"
        self._add("param", line, text)


def _py_param_route(node: ast.AST, param: _PyKind) -> str | None:
    """Where a Python node routes on an Mcp-Param header, or None."""
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
        name = _name_of(node.value)
        if name and _ROUTE_MAP_RE.search(snake(name)) and param.reads(node.slice):
            return f"looks up `{name}` by it"
        return None
    if not isinstance(node, ast.Call):
        return None
    url = py_fetch_url(node)
    if url is not None and param.reads(url):
        return "builds the URL it sends the request to from it"
    name = _callee(node.func)
    args = [*node.args, *(kw.value for kw in node.keywords)]
    if name == "get" and isinstance(node.func, ast.Attribute):
        owner = _name_of(node.func.value)
        if owner and _ROUTE_MAP_RE.search(snake(owner)) and node.args and param.reads(node.args[0]):
            return f"looks up `{owner}` by it"
        return None
    if name and _ROUTE_CALL_RE.search(snake(name)) and any(param.reads(a) for a in args):
        return f"passes it to `{name}`"
    return None


def _py_scope(nodes: list[ast.AST], found: _Found) -> None:
    kinds = {kind: _PyKind(kind) for kind in KINDS}
    for node in placed_nodes(nodes):
        value = assigned_value(node)
        if value is not None:
            names = target_names(node)
            for k in kinds.values():
                if k.direct(value):
                    k.bound.update(names)
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            for name in _assigned_names(node):
                if grant_name(name):
                    for k in kinds.values():
                        if k.decides(node.value):
                            found.decision(k.kind, node.lineno, partial(found.py_snippet, node.value),
                                           f"sets `{name}`")
        elif isinstance(node, ast.If):
            for k in kinds.values():
                if k.decides(node.test):
                    what = _outcome([*node.body, *node.orelse], grant_only=k.kind == "server")
                    if what:
                        found.decision(k.kind, node.lineno, partial(found.py_snippet, node.test), what)
        elif isinstance(node, ast.Assert):
            for k in (kinds["client"], kinds["param"]):
                if k.decides(node.test):
                    found.decision(k.kind, node.lineno, partial(found.py_snippet, node.test), "fails an assert")
        elif isinstance(node, ast.keyword) and grant_name(node.arg):
            for k in kinds.values():
                if k.decides(node.value):
                    found.decision(k.kind, getattr(node.value, "lineno", 0), partial(found.py_snippet, node.value),
                                   f"passes `{node.arg}`")
        if isinstance(node, (ast.Subscript, ast.Call)):
            route = _py_param_route(node, kinds["param"])
            if route:
                found.route(node.lineno, partial(found.py_snippet, node), route)


_PY_HINT_RE = re.compile(r"clientInfo|client_info|serverInfo|server_info|io\.modelcontextprotocol/|(?i:mcp[-_]param[-_])")


def _python_findings(text: str, path: Path, rel: str) -> list[Finding] | None:
    if _PY_HINT_RE.search(text) is None:
        return None
    try:
        tree = parse_python(text, path)
    except (SyntaxError, ValueError):
        return []
    found = _Found(rel, text)
    for _scope, nodes in py_scopes(tree):
        _py_scope(nodes, found)
    return list(found.items.values())


# ---------------------------------------------------------------------------
# TS/JS
# ---------------------------------------------------------------------------

_JS_SOURCES = {
    "client": re.compile(r"""\.\s*clientInfo\b|(['"])io\.modelcontextprotocol/clientInfo\1|\bgetClientVersion\s*\("""),
    "server": re.compile(r"""\.\s*serverInfo\b|(['"])io\.modelcontextprotocol/serverInfo\1|\bgetServerVersion\s*\("""),
    "param": re.compile(
        r"""(?:\bheaders\s*(?:\?\.)?\[\s*|\.\s*(?:get|header|getHeader)\s*\(\s*)(['"`])(?i:mcp-param-)[\w-]*\1"""),
}
_JS_HINT_RE = re.compile(r"clientInfo|serverInfo|getClientVersion|getServerVersion|io\.modelcontextprotocol/"
                         r"|(?i:mcp-param-)")
_JS_IF_RE = re.compile(r"(?<![\w$.])if\s*\(")
_JS_LOGICAL_RE = re.compile(r"&&|\|\|")
_JS_EQUALS_RE = re.compile(r"(?<![<>=!])(?:===?|!==?)(?!=)")
_JS_MEMBER_TEST_RE = re.compile(
    r"(?<![\w$])([A-Za-z_$][\w$]*)\s*\.\s*(?:includes|has|indexOf|some|test)\s*\("
    r"|\]\s*\.\s*(?:includes|indexOf|some)\s*\("
    r"|\.\s*(?:startsWith|endsWith)\s*\(\s*['\"`]"
)
_JS_REGEX_TEST_RE = re.compile(r"\.\s*test\s*\(")
_JS_THROW_RE = re.compile(r"\bthrow\b")
_JS_RETURN_RE = re.compile(r"\breturn\b")
_JS_STATUS_RE = re.compile(r"\.\s*(?:status|sendStatus|code)\s*\(\s*4\d\d\b")
#: A name or member assigned (`autoApprove =`, `policy.autoApprove =`, `isAdmin: boolean =`).
_JS_NAME_ASSIGN_RE = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*(?::[^=;\n,{}()]{1,80})?=(?![=>])")
_JS_PROPERTY_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*:(?!:)")
_JS_CALL_RE = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*\(")
_JS_SUBSCRIPT_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\?\.)?\[")
_JS_MAP_GET_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*get\s*\(")
_JS_ROUTE_PROPERTY_RE = re.compile(r"(?<![\w$.])(target|router|upstream|backend|origin)\s*:(?!:)")
_JS_FETCH_NAMES = frozenset({"fetch", "axios", "got", "ky", "request"})
_PROPERTY_END_RE = re.compile(r"[,}\n]")
_QUOTES = "'\"`"


def _js_return_counts(text: str, m: re.Match[str], grant_only: bool) -> bool:
    """Whether a `return` gives a decision: early, a literal, or a name that says so."""
    raw = text[m.end():m.end() + 80]
    after = raw.lstrip()
    if after.startswith("true"):
        return True
    line_rest = raw.lstrip(" \t")
    if not grant_only and (not line_rest or line_rest[0] in "\r\n"):
        return True  # `return` alone on its line returns undefined
    word = re.match(r"[\w$.]*", after)
    name = word.group().split(".")[-1] if word else ""
    if grant_only:
        return bool(name) and grant_name(name)
    if not after or after[0] in ";}" or after.startswith(("false", "null", "undefined")) or after[0] in _QUOTES:
        return True
    if after.startswith("{") and re.match(r"\{\s*['\"]?(?:error|isError)\b", after):
        return True
    return bool(name) and _decision_name(name)


class _JsKinds:
    """One TS/JS file's reads of each kind and the positions each question needs."""

    def __init__(self, js: JsFile) -> None:
        self.js = js
        text = js.text
        bindings = js_bindings(js)
        direct = {k: Positions(js.coded(p)) for k, p in _JS_SOURCES.items()}
        bound: dict[str, set[str]] = {k: set() for k in KINDS}
        for _start, names, vs, ve in bindings:
            for k in KINDS:
                if direct[k].first(vs, ve) is not None:
                    bound[k].update(names)
        self.refs = {k: Positions([*direct[k].matches, *js_name_refs(js, bound[k])]) for k in KINDS}
        self.logical = sorted(m.start() for m in js.coded(_JS_LOGICAL_RE))
        self.decisions = sorted(self._decision_positions())
        self.refuses = sorted(
            [m.start() for m in js.coded(_JS_THROW_RE)] + [m.start() for m in js.coded(_JS_STATUS_RE)]
            + [m.start() for m in js.coded(_JS_RETURN_RE) if _js_return_counts(text, m, grant_only=False)])
        grant_names = [m for m in js.coded(_JS_NAME_ASSIGN_RE) if grant_name(m.group(1))]
        grant_props = [m for m in js.coded(_JS_PROPERTY_RE) if grant_name(m.group(1))]
        self.grant_values = sorted([(m.start(), m.group(1), m.end(), statement_end(text, m.end(), JS_VALUE_WINDOW))
                                    for m in grant_names] + [(m.start(), m.group(1), m.end(), _property_end(text, m.end()))
                                                             for m in grant_props])
        self.grants = sorted(
            [start for start, _n, _s, _e in self.grant_values]
            + [m.start() for m in js.coded(_JS_RETURN_RE) if _js_return_counts(text, m, grant_only=True)]
            + [m.start() for m in js.coded(_JS_CALL_RE) if _GRANT_CALL_RE.match(snake(m.group(1)))])

    def _decision_positions(self) -> list[int]:
        """Where a comparison against a literal or a fixed name is."""
        js, text = self.js, self.js.text
        out: list[int] = []
        for m in js.coded(_JS_EQUALS_RE):
            right = text[m.end():m.end() + 64].lstrip()
            left = text[max(0, m.start() - 64):m.start()].rstrip()
            word_right = re.match(r"[A-Za-z_$][\w$]*", right)
            word_left = re.search(r"[A-Za-z_$][\w$]*$", left)
            if (right[:1] and right[0] in _QUOTES) or (left[-1:] and left[-1] in _QUOTES) or (
                    word_right and _fixed_name(word_right.group())) or (word_left and _fixed_name(word_left.group())):
                out.append(m.start())
        for m in js.coded(_JS_MEMBER_TEST_RE):
            if m.group(1) is None or _fixed_name(m.group(1)):
                out.append(m.start())
        out.extend(m.start() for m in js.coded(_JS_REGEX_TEST_RE) if _regex_before(text, m.start()))
        return out

    def decides(self, kind: str, start: int, end: int) -> bool:
        """Whether one clause of the test `start:end` reads `kind` and compares it."""
        i = bisect_left(self.logical, start)
        bounds = [start]
        while i < len(self.logical) and self.logical[i] < end and len(bounds) < JS_CLAUSES:
            bounds.append(self.logical[i])
            i += 1
        if i < len(self.logical) and self.logical[i] < end:
            end = self.logical[i]  # the clauses past the cap are not read
        bounds.append(end)
        refs = self.refs[kind]
        for a, b in zip(bounds, bounds[1:]):
            if refs.first(a, b) is not None and first_at(self.decisions, a, b) is not None:
                return True
        return False


def _regex_before(text: str, at: int) -> bool:
    """Whether a regex literal (`/.../i`) ends just before the `.test(` at `at`."""
    q = at - 1
    while q >= 0 and at - q <= 64 and text[q].isspace():
        q -= 1
    flags = 0
    while q >= 0 and flags < 8 and text[q] in "dgimsuvy":
        q -= 1
        flags += 1
    return q >= 0 and text[q] == "/"


def _property_end(text: str, start: int) -> int:
    stop = _PROPERTY_END_RE.search(text, start, start + JS_VALUE_WINDOW)
    return stop.start() if stop else min(len(text), start + JS_VALUE_WINDOW)


def _branch(js: JsFile, at: int) -> tuple[int, int] | None:
    """The block or single statement starting after blanks at `at`."""
    text = js.text
    limit = min(len(text), at + 256)
    while at < limit and text[at].isspace():
        at += 1
    if at >= len(text):
        return None
    if text[at] == "{":
        end = js.index.close.get(at)
        return (at, end) if end is not None else None
    return at, statement_end(text, at, JS_STATEMENT_WINDOW)


def _js_if_findings(js: JsFile, kinds: _JsKinds, found: _Found) -> None:
    text = js.text
    for m in js.coded(_JS_IF_RE):
        paren = m.end() - 1
        close = js.index.close.get(paren)
        if close is None:
            continue
        deciding = [k for k in KINDS if kinds.decides(k, paren + 1, close)]
        if not deciding:
            continue
        spans = []
        body = _branch(js, close + 1)
        if body is not None:
            spans.append(body)
            rest = body[1] + 1
            while rest < len(text) and rest - body[1] <= 256 and text[rest].isspace():
                rest += 1
            if text.startswith("else", rest) and not re.match(r"else\s+if\b", text[rest:rest + 16]):
                other = _branch(js, rest + 4)
                if other is not None:
                    spans.append(other)
        condition = partial(found.js_snippet, paren + 1, close)
        for kind in deciding:
            what = _js_outcome(kinds, spans, grant_only=kind == "server")
            if what:
                found.decision(kind, js.line(m.start()), condition, what)


def _js_outcome(kinds: _JsKinds, spans: list[tuple[int, int]], grant_only: bool) -> str | None:
    for start, end in spans:
        if first_at(kinds.grants, start, end) is not None:
            return "grants access or approval"
        if not grant_only and first_at(kinds.refuses, start, end) is not None:
            return "refuses the request or returns early"
    return None


def _js_grant_value_findings(js: JsFile, kinds: _JsKinds, found: _Found) -> None:
    for start, name, vs, ve in kinds.grant_values:
        for kind in KINDS:
            if kinds.decides(kind, vs, ve):
                found.decision(kind, js.line(start), partial(found.js_snippet, vs, ve), f"sets `{name}`")


def _js_route_findings(js: JsFile, kinds: _JsKinds, found: _Found) -> None:
    text, index = js.text, js.index
    refs = kinds.refs["param"]
    if not refs.starts:
        return
    for m in js.coded(_JS_SUBSCRIPT_RE):
        if _ROUTE_MAP_RE.search(snake(m.group(1))):
            bracket = m.end() - 1
            end = index.close.get(bracket)
            if end is not None and refs.first(bracket, end) is not None:
                found.route(js.line(m.start()), partial(found.js_snippet, m.start(), end + 1),
                            f"looks up `{m.group(1)}` by it")
    for pattern, routing in ((_JS_MAP_GET_RE, True), (_JS_CALL_RE, False)):
        for m in js.coded(pattern):
            name = m.group(1)
            if routing:
                if not _ROUTE_MAP_RE.search(snake(name)):
                    continue
                how = f"looks up `{name}` by it"
            elif name in _JS_FETCH_NAMES:
                how = "builds the URL it sends the request to from it"
            elif _ROUTE_CALL_RE.search(snake(name)):
                how = f"passes it to `{name}`"
            else:
                continue
            paren = m.end() - 1
            end = index.close.get(paren)
            if end is not None and refs.first(paren, end) is not None:
                found.route(js.line(m.start()), partial(found.js_snippet, m.start(), end + 1), how)
    for m in js.coded(_JS_ROUTE_PROPERTY_RE):
        end = _property_end(text, m.end())
        if refs.first(m.end(), end) is not None:
            found.route(js.line(m.start()), partial(found.js_snippet, m.start(), end),
                        f"sets the proxy's `{m.group(1)}` from it")


def _js_findings(text: str, rel: str) -> list[Finding] | None:
    if _JS_HINT_RE.search(text) is None:
        return None
    js = JsFile(text)
    kinds = _JsKinds(js)
    found = _Found(rel, text)
    if any(kinds.refs[k].starts for k in KINDS):
        _js_if_findings(js, kinds, found)
        _js_grant_value_findings(js, kinds, found)
        _js_route_findings(js, kinds, found)
    return list(found.items.values())


# ---------------------------------------------------------------------------
# nginx, Envoy, Gateway API and Istio
# ---------------------------------------------------------------------------

_NGINX_VARIABLE_RE = re.compile(r"\$http_mcp_param_[a-z0-9_]+", re.IGNORECASE)
#: Directives that log or set a header without deciding anything on it.
_NGINX_PASSIVE = frozenset({
    "log_format", "access_log", "error_log", "proxy_set_header", "add_header", "more_set_headers",
    "grpc_set_header", "fastcgi_param", "uwsgi_param", "scgi_param", "proxy_hide_header", "proxy_pass_header",
})
_YAML_MARKER_RE = re.compile(
    r"envoy|route_config|virtual_hosts|kind:\s*(?:HTTPRoute|GRPCRoute|VirtualService|AuthorizationPolicy)")
_YAML_HEADER_NAME_RE = re.compile(r"""(?i)\b(header_name|name)\s*:\s*['"]?(mcp-param-[\w.-]+)""")
_YAML_HEADER_KEY_RE = re.compile(r"""(?i)^\s*(?:-\s*)?['"]?(mcp-param-[\w.-]+)['"]?\s*:""")
_YAML_REQUEST_HEADERS_RE = re.compile(r"""(?i)request\.headers\[\s*['"]?(mcp-param-[\w.-]+)""")
_YAML_HEADERS_KEY_RE = re.compile(r"(?i)\bheaders?\s*:|\brequest_headers\b")
_YAML_SKIPPED_NAME_RE = re.compile(r"(?i)^(?:docker-)?compose|^openapi|^swagger|^\.gitlab-ci\.")
_LOOKBACK_LINES = 3


def _nginx_findings(text: str, rel: str) -> list[Finding] | None:
    if "$http_mcp_param_" not in text.lower():
        return None
    findings: list[Finding] = []
    directive: str | None = None
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.split("#", 1)[0]
        stripped = line.strip()
        if not stripped:
            continue
        if directive is None:
            directive = stripped.split()[0].lower()
        variable = _NGINX_VARIABLE_RE.search(line)
        if variable and directive not in _NGINX_PASSIVE:
            findings.append(make_finding(
                PARAM_HEADER_RULE, rel,
                f"nginx decides on {variable.group()} in a `{directive}` directive, an Mcp-Param header that "
                "mirrors a tool argument the model chose",
                number,
            ))
        if stripped.endswith((";", "{", "}")):
            directive = None
    return findings


def _yaml_findings(text: str, rel: str) -> list[Finding] | None:
    if "mcp-param-" not in text.lower() or _YAML_MARKER_RE.search(text) is None:
        return None
    lines = text.split("\n")
    findings: list[Finding] = []
    for i, line in enumerate(lines):
        header = _yaml_header(lines, i, line)
        if header:
            findings.append(make_finding(
                PARAM_HEADER_RULE, rel,
                f"a gateway route or access rule matches on the {header} header, an Mcp-Param header that mirrors "
                "a tool argument the model chose",
                i + 1,
            ))
    return findings


def _yaml_header(lines: list[str], i: int, line: str) -> str | None:
    m = _YAML_REQUEST_HEADERS_RE.search(line)
    if m:
        return m.group(1)
    under_headers = any(_YAML_HEADERS_KEY_RE.search(prev) for prev in lines[max(0, i - _LOOKBACK_LINES):i])
    m = _YAML_HEADER_NAME_RE.search(line)
    if m:
        if m.group(1).lower() == "header_name" or under_headers or _YAML_HEADERS_KEY_RE.search(line, 0, m.start()):
            return m.group(2)
        return None
    m = _YAML_HEADER_KEY_RE.match(line)
    return m.group(1) if m and under_headers else None


def _config_kind(name: str, rel: str) -> str | None:
    lower = name.lower()
    if lower.startswith("nginx") or lower.endswith(".conf"):
        return "nginx"
    if lower.endswith((".yaml", ".yml")) and not _YAML_SKIPPED_NAME_RE.search(name) and not any(
            part.startswith(".") for part in rel.split("/")[:-1]):
        return "yaml"
    return None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report code and gateway configs that decide access or routing on a value a
    peer or the model chose: a client's self-reported clientInfo, a server's
    self-reported serverInfo, or an Mcp-Param header.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path, rel, kind in project_files(project_root, lambda name: _config_kind(name, name) is not None):
        text = read_source(path, kind)
        if text is None:
            continue
        found: list[Finding] | None = None
        if kind == "py":
            with refusing_overflow(path):
                found = _python_findings(text, path, rel)
        elif kind == "js":
            found = _js_findings(text, rel)
        else:
            config = _config_kind(path.name, rel)
            if config == "nginx":
                found = _nginx_findings(text, rel)
            elif config == "yaml":
                found = _yaml_findings(text, rel)
        if found is None:
            continue
        scanned.add(rel)
        findings.extend(sorted(found, key=lambda f: (f.line_number or 0, f.rule_id, f.evidence)))
    return findings, scanned
