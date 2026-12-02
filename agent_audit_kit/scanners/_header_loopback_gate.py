"""A loopback-only gate decided by a header the caller writes (AAK-HOST-GATE-001).

jupyter-mcp-server before 2.1.3 (CVE-2026-137189) kept `/api/connect`, `/api/stop` and
`/api/healthz` to local callers with a `ManagementRouteSecurityMiddleware` that compared the
hostname the request named, its `Host` header, with `localhost`. Whoever reaches the port
writes that header: `Host: localhost` from another machine passed. Langflow's
CVE-2026-9186 is the same mistake with `X-Forwarded-For: 127.0.0.1`. The socket peer
(`request.client.host`, `req.socket.remoteAddress`) is the one address a remote caller cannot
choose.

AAK-DNS-REBIND-003 asks the opposite question and must keep asking it: a Host allow-list is
what stops DNS rebinding, because a rebound page sends its own name, while a peer check does
not (the rebound page's requests come from 127.0.0.1). A peer check stops a remote caller and
not rebinding; a Host check stops rebinding and not a remote caller on a non-loopback bind. A
server that gates on locality needs both, and the two rules together say so: 003 is cleared by
a Host or Origin read, this one by a peer read.

This module reads, per file:

* the comparisons of a value read from a header the client writes with a loopback name
  (`localhost`, `127.0.0.1` or any `127.` address, `::1`, `[::1]`, each with or without a
  port) by `==`, `!=`, `in` / `not in` a literal collection or a constant naming one,
  `.startswith`, and in TS/JS `===`, `!==`, `.includes`, `.startsWith`. The header reads are
  `_listener_routes`' Host forms (`PY_HEADER_READ_RE`, `js_reads_host_or_origin`'s pattern),
  plus `X-Forwarded-For`, `X-Real-IP`, `Forwarded` and `X-Forwarded-Host` by name, Flask's
  `access_route` and WSGI's `HTTP_X_FORWARDED_FOR` / `HTTP_X_REAL_IP` / `HTTP_FORWARDED`;
  a local assigned from one, and a function in the file that returns one, read the same;
* whether the comparison decides a refusal (401 or 403, or an exception named for one): it
  sits in an `if` test whose branch refuses, or in a function the file calls in such a test
  (`if not is_local(request): return 403`), or in a local such a test reads;
* whether the file reads the socket peer anywhere: Python `request.client` (and
  `.client.host`), `scope["client"]`, `request.remote_addr`, `REMOTE_ADDR`,
  `get_extra_info("peername")`, Tornado's `remote_ip`; TS/JS `req.socket.remoteAddress`,
  `req.connection.remoteAddress`, Hono's `c.env.incoming.socket` and `getConnInfo(...)`. A
  peer read anywhere clears the file, as a Host read clears 003, except a peer read that is
  only the fallback of a header read (`headers.get("x-forwarded-for") or request.client.host`,
  `req.headers["x-forwarded-for"] || req.socket.remoteAddress`): the caller who sends the
  header decides, and the peer is never consulted. Express's `req.ip` is not a peer read: under
  `trust proxy` Express takes it from X-Forwarded-For.

A file that binds every interface, or takes its host from the environment or the command line
(`_listener_routes.binds_beyond_loopback`), gets CRITICAL; any other HIGH, since then only a
local process, or a proxy in front of the listener, can send the header.

Each operand is read for at most `_OPERAND_LONGEST` characters, each TS/JS look-back for at
most `_BACK_WINDOW`.
"""

from __future__ import annotations

import ast
import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from pathlib import Path

from ._helpers import parse_python, refusing_overflow, walk_tree
from ._http_routes import CodeIndex
from ._listener_routes import _JS_HEADER_READ_RE, PY_HEADER_READ_RE, binds_beyond_loopback, js_reads_host_or_origin
from ._route_scoped_auth import _JS_IF_RE, _Consts, _js_statement_end, _refuses

RULE_ID = "AAK-HOST-GATE-001"

_LOOPBACK_RE = re.compile(
    r"(?:localhost|127(?:\.\d{1,3}){0,3}\.?|\[::1\]|::1|::ffff:127(?:\.\d{1,3}){0,3}\.?)(?::\d{1,5})?",
    re.IGNORECASE,
)
# Headers a client writes that speak of where it is, besides Host (PY_HEADER_READ_RE / the JS
# pattern): the proxy headers, read by name, and the framework fields built from them.
_FORWARDED_RE = re.compile(
    r"""["'](?:x-forwarded-for|x-real-ip|forwarded|x-forwarded-host)["']"""
    r"""|\bHTTP_(?:X_FORWARDED_FOR|X_REAL_IP|FORWARDED|X_FORWARDED_HOST)\b|\baccess_route\b""",
    re.IGNORECASE,
)
_HEADER_NAMES = (
    (re.compile(r"x-forwarded-for|X_FORWARDED_FOR|access_route", re.I), "X-Forwarded-For"),
    (re.compile(r"x-real-ip|X_REAL_IP", re.I), "X-Real-IP"),
    (re.compile(r"x-forwarded-host|X_FORWARDED_HOST", re.I), "X-Forwarded-Host"),
    (re.compile(r"""["']forwarded["']|HTTP_FORWARDED\b""", re.I), "Forwarded"),
)
_PY_PEER_KEYS = frozenset({"client", "REMOTE_ADDR"})
_PY_REQUEST_NAMES = frozenset({"request", "req", "websocket", "ws", "conn", "connection"})
_JS_PEER_RE = re.compile(
    r"\.\s*(?:socket|connection)\s*\.\s*remoteAddress\b|\bincoming\s*\.\s*socket\b|\bgetConnInfo\s*\("
)
_HINT_RE = re.compile(r"localhost|127\.|::1", re.IGNORECASE)
# A refusal: 401, 403, or 421 (Misdirected Request, what jupyter-mcp-server answers a wrong Host).
_REFUSAL_CODES = (401, 403, 421)
_JS_REFUSE_RE = re.compile(r"(?<![\w$.])(?:40[13]|421)(?![\w$.])")
_REFUSAL_HINT_RE = re.compile(
    r"(?<![\w$.])(?:40[13]|421)(?![\w$.])|forbidden|unauthori[sz]ed|PermissionDenied|PermissionError", re.IGNORECASE)
_PEER_OWNERS = frozenset({"scope", "environ", "META"})
_OPERAND_LONGEST = 400
_BACK_WINDOW = 160


def _loopback(value: object) -> bool:
    return isinstance(value, str) and bool(_LOOPBACK_RE.fullmatch(value))


def _header_name_or_none(text: str) -> str | None:
    for pattern, name in _HEADER_NAMES:
        if pattern.search(text):
            return name
    return "Host" if PY_HEADER_READ_RE.search(text) or _JS_HEADER_READ_RE.search(text) else None


def _header_name(text: str) -> str:
    return _header_name_or_none(text) or "Host"


@dataclass(frozen=True)
class HeaderGate:
    """The first comparison in a file that decides a refusal on a client-written header."""

    line: int
    header: str

    def evidence(self, beyond_loopback: bool) -> str:
        who = ("a caller that can reach the port sets this header itself"
               if beyond_loopback else
               "a local process, or a proxy in front of this listener, sets this header itself")
        return (f"line {self.line} keeps callers to loopback by comparing the request's {self.header} header "
                f"with a loopback name, and nothing in this file reads the socket peer: {who}; compare the "
                "socket peer (request.client.host / req.socket.remoteAddress) and keep the Host allow-list for "
                "DNS rebinding (CVE-2026-137189, CVE-2026-9186)")


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------


class _Source:
    """An AST node's text, for the header patterns: whole lines are not enough, since a
    comparison's two sides share one. Columns count UTF-8 bytes."""

    def __init__(self, text: str) -> None:
        self.data = text.encode("utf-8", "surrogatepass")
        self.starts = [0]
        at = self.data.find(b"\n")
        while at >= 0:
            self.starts.append(at + 1)
            at = self.data.find(b"\n", at + 1)

    def text(self, node: ast.AST) -> str:
        line, col = getattr(node, "lineno", 0), getattr(node, "col_offset", 0)
        end_line, end_col = getattr(node, "end_lineno", None), getattr(node, "end_col_offset", None)
        if not line or end_line is None or end_col is None or line > len(self.starts):
            return ""
        start = self.starts[line - 1] + col
        end = self.starts[end_line - 1] + end_col if end_line <= len(self.starts) else len(self.data)
        return self.data[start:min(end, start + _OPERAND_LONGEST)].decode("utf-8", "replace")


class _PyFile:
    """One pass over a module: what reads a header, what reads the peer, what refuses."""

    def __init__(self, tree: ast.Module, text: str) -> None:
        self.source = _Source(text)
        self.consts = _Consts(tree)
        self.parents: dict[int, ast.AST] = {}
        self.scope_of: dict[int, ast.AST] = {}
        self.functions: dict[str, ast.AST] = {}
        self.nodes: list[ast.AST] = []
        stack: list[tuple[ast.AST, ast.AST]] = [(tree, tree)]
        while stack:
            node, scope = stack.pop()
            self.nodes.append(node)
            self.scope_of[id(node)] = scope
            inner = scope
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, node)
                inner = node
            for child in ast.iter_child_nodes(node):
                self.parents[id(child)] = node
                stack.append((child, inner))
        self.header_locals: dict[tuple[int, str], str] = {}
        self.header_functions: dict[str, str] = {}
        self._first_header: dict[int, tuple[dict[int, int], int]] = {}
        self._loopback_consts: dict[int, tuple[tuple[str, ...], bool]] = {}
        self._bind_locals()

    def _bind_locals(self) -> None:
        """Locals assigned from a header read, then functions that return one (each
        pass sees what the one before it found, so `ip = caller_ip(request)` reads as one)."""
        assigns = [n for n in self.nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr))]
        returns = [n for n in self.nodes if isinstance(n, ast.Return) and n.value is not None]
        calls = [n for n in self.nodes if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                 and n.func.id in self.functions and n.args]
        for _ in range(2):
            # `_is_local_hostname(request.url.hostname)`: the parameter holds the header.
            for call in calls:
                func = self.functions[_owner(call.func)]
                params = func.args.args if isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)) else []
                for arg, param in zip(call.args, params):
                    if self.reads_header(arg):
                        self.header_locals.setdefault((id(func), param.arg), self.header(arg))
            for node in assigns:
                value = node.value
                if value is None or not self.reads_header(value):
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        self.header_locals.setdefault((id(self.scope_of[id(node)]), target.id), self.header(value))
            for ret in returns:
                scope = self.scope_of[id(ret)]
                value = ret.value
                if value is not None and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                        and self.reads_header(value):
                    self.header_functions.setdefault(scope.name, self.header(value))

    def header(self, node: ast.AST) -> str:
        """Which header a read takes, through the locals and functions that carry it."""
        inner = node
        while True:
            if isinstance(inner, ast.Name):
                found = self.header_locals.get((id(self.scope_of.get(id(inner))), inner.id))
                if found:
                    return found
            if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name) \
                    and inner.func.id in self.header_functions:
                return self.header_functions[inner.func.id]
            if isinstance(inner, ast.BoolOp):
                inner = inner.values[0]
                continue
            if isinstance(inner, (ast.Subscript, ast.Attribute)) and not _header_name_or_none(self.source.text(inner)):
                inner = inner.value
                continue
            if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) \
                    and not _header_name_or_none(self.source.text(inner)):
                inner = inner.func.value
                continue
            return _header_name(self.source.text(inner))

    def reads_header(self, node: ast.AST | None) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Name):
            return (id(self.scope_of.get(id(node))), node.id) in self.header_locals
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in self.header_functions:
            return True
        text = self.source.text(node)
        if PY_HEADER_READ_RE.search(text) or _FORWARDED_RE.search(text):
            return True
        # `host.split(":")[0]`, `ip.strip()`: a transform of a local that reads one.
        inner = node
        while isinstance(inner, (ast.Subscript, ast.Call, ast.Attribute)):
            inner = inner.value if isinstance(inner, (ast.Subscript, ast.Attribute)) else inner.func
            if isinstance(inner, ast.Name):
                return self.reads_header(inner)
        return False

    def _is_peer(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Attribute):
            if node.attr in ("remote_addr", "remote_ip"):
                return True
            if node.attr == "client":
                owner = node.value
                return (isinstance(owner, ast.Name) and owner.id in _PY_REQUEST_NAMES) or (
                    isinstance(owner, ast.Attribute) and owner.attr == "request")
        if isinstance(node, ast.Subscript):
            key = node.slice
            return isinstance(key, ast.Constant) and key.value in _PY_PEER_KEYS and _owner(node.value) in _PEER_OWNERS
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
            key = node.args[0]
            if not isinstance(key, ast.Constant):
                return False
            if node.func.attr == "get" and key.value in _PY_PEER_KEYS and _owner(node.func.value) in _PEER_OWNERS:
                return True
            return node.func.attr == "get_extra_info" and key.value == "peername"
        return False

    def reads_peer(self) -> bool:
        """A peer read that is not only the fallback of a header read."""
        for node in self.nodes:
            if not self._is_peer(node):
                continue
            outer = node
            parent = self.parents.get(id(outer))
            while isinstance(parent, ast.Attribute) and parent.value is outer:  # request.client -> .client.host
                outer, parent = parent, self.parents.get(id(parent))
            if isinstance(parent, ast.BoolOp) and isinstance(parent.op, ast.Or):
                positions, first = self._header_position(parent)
                if first < positions.get(id(outer), 0):
                    continue
            if isinstance(parent, ast.Call) and outer in parent.args[1:] and isinstance(parent.func, ast.Attribute) \
                    and parent.func.attr == "get" and self.reads_header(parent):
                continue
            return True
        return False

    def _header_position(self, op: ast.BoolOp) -> tuple[dict[int, int], int]:
        """Where each value of an `or` sits, and the first that reads a header, once per `or`:
        `a or request.client or request.client or ...` asked again for every peer read."""
        found = self._first_header.get(id(op))
        if found is None:
            positions = {id(value): i for i, value in enumerate(op.values)}
            first = next((i for i, value in enumerate(op.values) if self.reads_header(value)), len(op.values))
            found = (positions, first)
            self._first_header[id(op)] = found
        return found

    def _has_loopback(self, values: tuple[str, ...]) -> bool:
        """Whether a collection names a loopback host, once per constant (held, so its id stays its own)."""
        found = self._loopback_consts.get(id(values))
        if found is None:
            found = (values, any(_loopback(v) or v == "127." for v in values))
            self._loopback_consts[id(values)] = found
        return found[1]

    def loopback_compare(self, node: ast.AST) -> ast.AST | None:
        """The header-reading side of a comparison with a loopback name, or None."""
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            op, left, right = node.ops[0], node.left, node.comparators[0]
            if isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)):
                for side, other in ((left, right), (right, left)):
                    if isinstance(other, ast.Constant) and _loopback(other.value) and self.reads_header(side):
                        return side
            elif isinstance(op, (ast.In, ast.NotIn)):
                values = self.consts.resolve(right)
                if values and self._has_loopback(values) and self.reads_header(left):
                    return left
                if isinstance(left, ast.Constant) and _loopback(left.value) and self.reads_header(right):
                    return right
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args \
                and node.func.attr in ("startswith", "endswith"):
            values = self.consts.resolve(node.args[0])
            if values and self._has_loopback(values) and self.reads_header(node.func.value):
                return node.func.value
        return None

    def _refusing_ifs(self) -> list[ast.stmt]:
        """`if` and `while` statements a branch of which refuses, found bottom-up once:
        a statement refuses when its own head does or a statement in its blocks does."""
        refuses: dict[int, bool] = {}
        out: list[ast.stmt] = []
        for node in reversed(self.nodes):
            if not isinstance(node, ast.stmt):
                continue
            inner = [item for field in ("body", "orelse", "finalbody")
                     for item in (getattr(node, field, None) or []) if isinstance(item, ast.stmt)]
            inner += [item for handler in (getattr(node, "handlers", None) or []) for item in handler.body]
            below = any(refuses.get(id(item), False) for item in inner)
            refuses[id(node)] = below or _refuses(node, _REFUSAL_CODES)
            if below and isinstance(node, (ast.If, ast.While)):
                out.append(node)
        return out

    def gate(self) -> HeaderGate | None:
        tests = self._refusing_ifs()
        if not tests:
            return None
        # What a refusing test calls or reads: function names and locals.
        called: set[str] = set()
        read: set[tuple[int, str]] = set()
        in_tests: set[int] = set()
        for test in tests:
            for node in _expressions_of(test.test):  # type: ignore[attr-defined]
                in_tests.add(id(node))
                if isinstance(node, ast.Call):
                    name = node.func.id if isinstance(node.func, ast.Name) else (
                        node.func.attr if isinstance(node.func, ast.Attribute) else "")
                    if name:
                        called.add(name)
                elif isinstance(node, ast.Name):
                    read.add((id(self.scope_of.get(id(node))), node.id))
        found: list[tuple[int, str]] = []
        for node in self.nodes:
            side = self.loopback_compare(node)
            if side is None:
                continue
            if id(node) in in_tests or self._decides(node, called, read):
                found.append((getattr(node, "lineno", 0), self.header(side)))
        if not found:
            return None
        line, header = min(found)
        return HeaderGate(line, header)

    def _decides(self, node: ast.AST, called: set[str], read: set[tuple[int, str]]) -> bool:
        """Whether a comparison outside a refusing test still decides one: it is what a
        function the test calls returns, or what a local the test reads holds."""
        parent = self.parents.get(id(node))
        while parent is not None and not isinstance(parent, ast.stmt):
            parent = self.parents.get(id(parent))
        scope = self.scope_of.get(id(node))
        if isinstance(parent, (ast.Return, ast.If)) and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if scope.name in called:
                return True
        if isinstance(parent, (ast.Assign, ast.AnnAssign)):
            targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
            return any(isinstance(t, ast.Name) and (id(scope), t.id) in read for t in targets)
        return False


def _expressions_of(node: ast.AST) -> list[ast.AST]:
    out: list[ast.AST] = []
    stack = [node]
    while stack:
        item = stack.pop()
        out.append(item)
        if not isinstance(item, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)):
            stack.extend(ast.iter_child_nodes(item))
    return out


def _owner(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    return node.attr if isinstance(node, ast.Attribute) else ""


def _py_gate(tree: ast.Module, text: str) -> HeaderGate | None:
    found = _PyFile(tree, text)
    if found.reads_peer():
        return None
    return found.gate()


# ---------------------------------------------------------------------------
# TS/JS
# ---------------------------------------------------------------------------

_JS_FORWARDED_RE = re.compile(
    r"""(?:\.\s*(?:get|header)\s*\(\s*|\bheaders\s*\[\s*)["'](?:x-forwarded-for|x-real-ip|forwarded|x-forwarded-host)["']"""
    r"""|\bheaders\s*\.\s*(?:forwarded)\b""",
    re.IGNORECASE,
)
_JS_ASSIGN_RE = re.compile(r"(?<![\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]{1,400})")
_JS_DESTRUCTURE_RE = re.compile(
    r"(?<![\w$.])(?:const|let|var)\s*\{([^{}]{0,200})\}\s*=\s*[\w$.]{0,80}\bheaders\b")
_JS_FUNCTION_HEAD_RE = re.compile(
    r"(?<![\w$.])(?:function\s+([A-Za-z_$][\w$]*)\s*\("
    r"|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b[^(]{0,40}\(|\([^()]{0,200}\)\s*=>|[A-Za-z_$][\w$]*\s*=>))"
)
_JS_ARRAY_NAME_RE = re.compile(r"(?<![\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+Set\s*\(\s*)?\[")
_JS_OPERATOR_AFTER_RE = re.compile(r"\s*(?:===?|!==?)\s*")
_JS_OPERATOR_BEFORE_RE = re.compile(r"(?:===?|!==?)\s*$")
_JS_CALL_BEFORE_RE = re.compile(r"\.\s*(?:startsWith|includes|endsWith)\s*\(\s*$")
_JS_ELSE_AT_RE = re.compile(r"\s*else\b")
_JS_INCLUDES_RE = re.compile(r"\]\s*\.\s*includes\s*\(")
_JS_MEMBER_TEST_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*(?:includes|has)\s*\(")
_JS_CALLED_RE = re.compile(r"([A-Za-z_$][\w$]*)\s*\(")
_JS_TRANSFORM_RE = re.compile(r"(?:\s*\??\.\s*(?:split\([^()]{0,30}\)\s*\[\s*\d+\s*\]|trim\(\)|toLowerCase\(\)))+$")


class _JsFile:
    def __init__(self, text: str) -> None:
        self.text = text
        self.index = CodeIndex(text)
        self._opener = {close: start for start, close in self.index.close.items() if text[start] == "["}
        self.header_names = self._header_names()
        self.params: dict[str, list[tuple[int, int, str]]] = {}
        self.loopback_strings = sorted(
            start for start, end in self.index._strings.items() if _loopback(text[start + 1:end - 1]))

    def _reads(self, operand: str) -> bool:
        return bool(_JS_HEADER_READ_RE.search(operand) or _JS_FORWARDED_RE.search(operand))

    def _header_names(self) -> dict[str, str]:
        """Locals that hold a header read, with the header's name."""
        names: dict[str, str] = {}
        for m in _JS_DESTRUCTURE_RE.finditer(self.text):
            if self.index.in_code(m.start()):
                for part in m.group(1).split(","):
                    key, _, local = part.partition(":")
                    if key.strip().strip("'\"").lower() == "host":
                        names[(local or key).strip()] = "Host"
        for _ in range(2):
            for m in _JS_ASSIGN_RE.finditer(self.text):
                if not self.index.in_code(m.start()) or m.group(1) in names:
                    continue
                value = m.group(2)
                lead = re.match(r"\s*([A-Za-z_$][\w$]*)", value)
                if self._reads(value):
                    names[m.group(1)] = _header_name(value)
                elif lead and lead.group(1) in names:
                    names[m.group(1)] = names[lead.group(1)]
        return names

    def _loopback_between(self, start: int, end: int) -> bool:
        i = bisect_right(self.loopback_strings, start)
        return i < len(self.loopback_strings) and self.loopback_strings[i] < end

    def _param(self, name: str, at: int) -> str | None:
        """The header a parameter holds, when `at` is inside a function a refusing test
        calls with a header read in that parameter's place."""
        spans = self.params.get(name)
        if not spans:
            return None
        i = bisect_right(spans, (at, len(self.text) + 1, ""))
        for start, end, header in spans[max(0, i - 4):i]:
            if start <= at < end:
                return header
        return None

    def operand_header(self, operand: str, at: int = -1) -> str:
        cleaned = _JS_TRANSFORM_RE.sub("", operand.strip()).strip().lstrip("!(").strip()
        return self.header_names.get(cleaned) or self._param(cleaned, at) or _header_name(cleaned)

    def reads_header(self, operand: str, at: int = -1) -> bool:
        operand = _JS_TRANSFORM_RE.sub("", operand.strip()).strip().lstrip("!(").strip()
        if not operand:
            return False
        if self._reads(operand):
            return True
        return operand in self.header_names or self._param(operand, at) is not None

    def reads_peer(self) -> bool:
        text = self.text
        for m in _JS_PEER_RE.finditer(text):
            if not self.index.in_code(m.start()):
                continue
            back = text[max(0, m.start() - _BACK_WINDOW):m.start()]
            head = re.search(r"(?:\|\||\?\?)\s*[\w$.]*$", back)
            if head is not None and self._reads(back[:head.start()]):
                continue
            return True
        return False

    def _arrays(self) -> dict[str, tuple[int, int]]:
        """Names bound to an array (or a Set of one) of literals: `const LOCAL = [...]`."""
        out: dict[str, tuple[int, int]] = {}
        for m in _JS_ARRAY_NAME_RE.finditer(self.text):
            bracket = m.end() - 1
            close = self.index.close.get(bracket)
            if close is not None and self.index.in_code(m.start()):
                out[m.group(1)] = (bracket, close)
        return out

    def comparisons(self) -> list[tuple[int, str]]:
        """(offset, header operand) of every comparison of a header read with a loopback name."""
        text, index = self.text, self.index
        arrays = self._arrays()
        loopback_arrays = sorted(name for name, span in arrays.items() if self._loopback_between(*span))
        found: list[tuple[int, str]] = []
        for start in self.loopback_strings:
            end = index._strings[start]
            after = _JS_OPERATOR_AFTER_RE.match(text, end)
            if after is not None:
                right = re.match(r"[^;,&|)\n?]{1,200}", text[after.end():after.end() + 200])
                if right and self.reads_header(right.group(0), start):
                    found.append((start, self.operand_header(right.group(0), start)))
                    continue
            back = text[max(0, start - _BACK_WINDOW):start]
            for pattern in (_JS_OPERATOR_BEFORE_RE, _JS_CALL_BEFORE_RE):
                op = pattern.search(back)
                if op is None:
                    continue
                left = back[:op.start()]
                left_side = re.search(r"[!\w$.?\[\]\"'()\s:-]{1,160}$", left)
                if left_side is None:
                    continue
                piece = re.split(r"&&|\|\||[(;{,=]\s*(?=[\w$!])", left_side.group(0))[-1]
                if self.reads_header(piece, start):
                    found.append((start, self.operand_header(piece, start)))
                    break
        if loopback_arrays:
            names = set(loopback_arrays)
            for m in _JS_MEMBER_TEST_RE.finditer(text):
                if m.group(1) not in names:
                    continue
                spans = index.args(m.end() - 1)
                operand = text[spans[0][0]:spans[0][1]] if spans else ""
                if operand and index.in_code(m.start()) and self.reads_header(operand, m.start()):
                    found.append((m.start(), self.operand_header(operand, m.start())))
        for m in _JS_INCLUDES_RE.finditer(text):
            close = m.start()
            opener = self._opener.get(close)
            if opener is None or text[opener] != "[" or not self._loopback_between(opener, close):
                continue
            spans = index.args(m.end() - 1)
            operand = text[spans[0][0]:spans[0][1]] if spans else ""
            if operand and self.reads_header(operand, opener):
                found.append((opener, self.operand_header(operand, opener)))
        return sorted(found)

    def gate(self) -> HeaderGate | None:
        text, index = self.text, self.index
        if not self.loopback_strings:
            return None
        refusals = [m.start() for m in _JS_REFUSE_RE.finditer(text) if index.in_code(m.start())]
        heads: list[tuple[int, int]] = []
        for m in _JS_IF_RE.finditer(text):
            paren = m.end() - 1
            close = index.close.get(paren)
            if close is not None and index.in_code(m.start()):
                heads.append((paren, close))
        refusing: list[tuple[int, int]] = []
        known: dict[int, int] = {}
        for paren, close in reversed(heads):
            end = _js_statement_end(index, close + 1, len(text), known)
            tail = _JS_ELSE_AT_RE.match(text, end)
            body_end = _js_statement_end(index, tail.end(), len(text), known) if tail else end
            i = bisect_right(refusals, close)
            if i < len(refusals) and refusals[i] < body_end:
                refusing.append((paren, close))
        refusing.reverse()
        if not refusing:
            return None
        functions = self._functions()
        called: set[str] = set()
        for p, c in refusing:
            for m in _JS_CALLED_RE.finditer(text, p + 1, c):
                name = m.group(1)
                called.add(name)
                if name not in functions:
                    continue
                start, end, params = functions[name]
                for arg, param in zip(index.args(m.end() - 1) or [], params):
                    operand = text[arg[0]:min(arg[1], arg[0] + _OPERAND_LONGEST)]
                    if self.reads_header(operand):
                        self.params.setdefault(param, []).append((start, end, self.operand_header(operand)))
        for spans_of in self.params.values():
            spans_of.sort()
        comparisons = self.comparisons()
        if not comparisons:
            return None
        spans = sorted([*refusing, *((s, e) for name, (s, e, _) in functions.items() if name in called)])
        starts = [s for s, _ in spans]
        for offset, header in comparisons:
            i = bisect_left(starts, offset)
            # The nearest few spans opening before it: conditions and gate functions rarely nest deeper.
            if any(s < offset < e for s, e in spans[max(0, i - 4):i]):
                return HeaderGate(index.line_of(offset), header)
        return None

    def _functions(self) -> dict[str, tuple[int, int, list[str]]]:
        """Named functions: the span of each body and its parameter names."""
        out: dict[str, tuple[int, int, list[str]]] = {}
        text, index = self.text, self.index
        for m in _JS_FUNCTION_HEAD_RE.finditer(text):
            if not index.in_code(m.start()):
                continue
            name = m.group(1) or m.group(2)
            head = text[m.start():m.end()]
            at = _skip(text, m.end())
            params = ""
            if head.rstrip().endswith("=>"):
                arrow = head.rstrip()[:-2].rstrip()
                params = arrow[arrow.rfind("(") + 1:-1] if arrow.endswith(")") else re.split(r"[\s=]", arrow)[-1]
            else:
                paren = m.end() - 1
                close = index.close.get(paren)
                if close is not None:
                    params = text[paren + 1:close]
                    at = _skip(text, close + 1)
            names = [re.split(r"[\s:=]", part.strip())[0] for part in params.split(",")][:8]
            if at < len(text) and text[at] == "{":
                out.setdefault(name, (at, index.close.get(at, at), names))
            else:
                out.setdefault(name, (at, _js_statement_end(index, at, len(text)), names))
        return out


def _skip(text: str, at: int) -> int:
    while at < len(text) and text[at].isspace():
        at += 1
    return at


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

_PY_SUFFIXES = (".py",)
_JS_SUFFIXES = (".ts", ".tsx", ".js", ".mjs", ".cjs")


def header_gate(path: Path, text: str) -> HeaderGate | None:
    """The file's loopback gate on a client-written header, or None.

    Args:
        path: The file, for a refusal to be filed against.
        text: Its source.

    Returns:
        A HeaderGate when a comparison of such a header with a loopback name decides a
        refusal and the file reads no socket peer; None otherwise.
    """
    if not _HINT_RE.search(text) or not _REFUSAL_HINT_RE.search(text):
        return None
    suffix = path.suffix.lower()
    if suffix in _PY_SUFFIXES:
        if not (PY_HEADER_READ_RE.search(text) or _FORWARDED_RE.search(text)):
            return None
        try:
            tree = parse_python(text, path)
        except (SyntaxError, ValueError):
            return None
        with refusing_overflow(path):
            return walk_tree(_py_gate, tree, text)
        return None
    if suffix in _JS_SUFFIXES:
        if not (js_reads_host_or_origin(text) or _JS_FORWARDED_RE.search(text)):
            return None
        found = _JsFile(text)
        if found.reads_peer():
            return None
        return found.gate()
    return None


__all__ = ["RULE_ID", "HeaderGate", "binds_beyond_loopback", "header_gate"]
