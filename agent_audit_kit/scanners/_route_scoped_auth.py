"""Auth middleware that checks credentials only under a path prefix (AAK-AUTH-PREFIX-001).

aiui before 0.3.155 (CVE-2026-140348) had an ASGI `AuthEnforcementMiddleware` that
answered 401 only when `path.startswith("/api/")`. The routes that ran agents, `/agents`,
`/sessions`, `/run` and `/teams`, were registered outside that prefix, so they answered
anyone who could reach the port, while the file read as authenticated to every check that
asks only whether an auth marker is present. 0.3.155 inverted the test: every request needs
the key except a short list of public paths.

This module reads, per file, the middleware that refuses a request (401 or 403, an
`HTTPException` with either, an exception named for it) and the paths under which it does:

* Python, by the syntax tree: a function under `@app.middleware("http")` or Flask's
  `before_request`, a `BaseHTTPMiddleware` subclass's `dispatch`, and an ASGI class whose
  `__call__(self, scope, receive, send)` is passed to `add_middleware`, `Middleware(...)` or
  called on an app. A refusal is path-scoped when it sits under a positive test of the path
  (`request.url.path`, `request.path`, `scope["path"]`, `scope.get("path")`, or a local
  assigned from one): `.startswith("/p")` or a tuple of prefixes, `re.match("^/p", path)`,
  `"/p" in path`, `path == "/p"`, `path in {...}`, read through `not`, `and` and `or`, and
  through an earlier `if not path.startswith("/p"): return await call_next(request)` that
  lets every other path through. A refusal under no such test (`path not in EXEMPT_PATHS`,
  `not path.startswith(("/health", "/static"))`) covers every path: that is the deny-by-
  default shape, and it clears the file. A class's refusal inside a helper method it calls
  (`self._check(...)`) counts where the call is.
* TS/JS, by the bracket reader (`_http_routes.CodeIndex`): `X.use("/p", auth)` where `auth`
  is named for a credential (`_listener_routes`' reading of a middleware name) or matches
  an auth marker AAK-MCPWN-001 or AAK-MCP-HTTP-NOAUTH-SERVER-001 reads, mounted over the
  path tree `_listener_routes._Mounts` keeps; `X.use(auth)` with no path covers everything;
  and an inline `X.use((req, res, next) => {...})` whose 401 or 403 sits under
  `if (req.path.startsWith("/p"))`, read the way the Python tests are.

A middleware counts only when its text reads a credential (`CREDENTIAL_RE`, or one of those
markers): a CSRF or IP check is not the auth this rule speaks of. It fires when the file also
registers a route, by a literal path, that no scoped middleware covers, that is not on the
middleware's own list of paths (`path not in EXEMPT_PATHS`), that reads no credential of its
own (its registration or handler, as AAK-DNS-REBIND-003 asks), and that is not a public path:
`/`, a health check, static files, docs, login. A router's routes count only where the file
says where it is mounted (`APIRouter(prefix=...)` or `Blueprint(url_prefix=...)` included in
the file, `app.use("/p", router)`, a Starlette `Mount("/p", routes=[...])`), since a router
mounted elsewhere sits under a prefix this file cannot see.

Every walk is bounded: the Python tree is walked once per middleware and once for the routes
inside `walk_tree`, each JS condition is read for at most `_CONDITION_LONGEST` characters,
and each middleware argument for `_ARG_WINDOW`.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Callable

from ._helpers import PatternSpans, parse_python, refusing_overflow, walk_nodes, walk_tree
from ._http_routes import CodeIndex, find_calls
from ._listener_routes import (
    _JS_APP_FACTORIES,
    _JS_APP_NAMES,
    _JS_BIND_RE,
    CREDENTIAL_RE,
    _lead,
    _Lines,
    _Mounts,
    _names_credential,
    binds_beyond_loopback,
)
from .mcp_server_auth import _AUTH_MARKER_RE

RULE_ID = "AAK-AUTH-PREFIX-001"

_ROUTES_SHOWN = 3
# A route path, or a handler name, naming something that acts: these make the finding CRITICAL.
_ACTION_WORDS = frozenset({
    "run", "runs", "exec", "execute", "invoke", "agent", "agents", "session", "sessions", "team", "teams",
    "tool", "tools", "mcp", "chat", "upload", "uploads", "admin", "config", "configs",
})
# The first segment of a path that is public by convention: health checks, static files,
# docs, sign-in. `/` is public too (an index page), and so is a path whose first segment is
# a parameter or a wildcard (`/{path:path}`, `/:slug`, `*`), which is usually an SPA shell.
_PUBLIC_SEGMENTS = frozenset({
    "health", "healthz", "healthcheck", "health-check", "livez", "readyz", "live", "ready", "ping",
    "static", "assets", "public", "favicon.ico", "robots.txt", "docs", "redoc", "openapi.json", "swagger",
    "swagger-ui", ".well-known", "login", "logout", "signin", "signup", "register", "callback", "oauth",
})
_WORD_SPLIT_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")


# ---------------------------------------------------------------------------
# What a guard covers: a set of (kind, value) tests on the request path
# ---------------------------------------------------------------------------

_PREFIX, _SUBSTRING, _EXACT = "prefix", "substring", "exact"
Guard = frozenset  # of (kind, value) pairs: the paths a refusal can reach


# More `"/x" in path` tests than this in one file are taken to cover every path: each
# would be searched for in every route.
_SUBSTRINGS_READ = 64


class _Covers:
    """Whether a route path is one a set of guards reaches: prefixes by a trie walked once
    along the path, exact paths by a set, substrings by search (at most `_SUBSTRINGS_READ`).
    Testing each guard against each route grew with their product."""

    _END = ""

    def __init__(self, guards: frozenset[tuple[str, str]]) -> None:
        self._trie: dict[str, dict] = {}
        self._exact = {value for kind, value in guards if kind == _EXACT}
        self._substrings = sorted(value for kind, value in guards if kind == _SUBSTRING)
        self._everything = len(self._substrings) > _SUBSTRINGS_READ
        for kind, value in guards:
            if kind != _PREFIX:
                continue
            node = self._trie
            for char in value:
                node = node.setdefault(char, {})
            node[self._END] = {}

    def __call__(self, path: str) -> bool:
        if self._everything or path in self._exact:
            return True
        node = self._trie
        if self._END in node:
            return True
        for char in path:
            below = node.get(char)
            if below is None:
                break
            node = below
            if self._END in node:
                return True
        return any(value in path for value in self._substrings)


def _describe(guards: frozenset[tuple[str, str]]) -> str:
    words = {_PREFIX: "starting with", _SUBSTRING: "containing", _EXACT: "equal to"}
    parts = []
    for kind in (_PREFIX, _EXACT, _SUBSTRING):
        values = sorted(v for k, v in guards if k == kind)
        if values:
            parts.append(f"{words[kind]} " + " or ".join(f'"{v}"' for v in values))
    return ", or ".join(parts)


def _is_public(path: str) -> bool:
    segments = [s for s in path.split("/") if s]
    if not segments:
        return True
    first = segments[0].lower()
    return first in _PUBLIC_SEGMENTS or first[:1] in ("{", ":", "*", "<")


def _names_action(*names: str) -> bool:
    for name in names:
        for part in re.split(r"[^A-Za-z0-9]+", name):
            if {w.lower() for w in _WORD_SPLIT_RE.findall(part)} & _ACTION_WORDS:
                return True
    return False


@lru_cache(maxsize=1)
def _middleware_markers() -> re.Pattern[str]:
    """AAK-MCPWN-001's auth markers, as one pattern. Imported here, not at the top:
    `mcp_middleware` imports this module."""
    from .mcp_middleware import _AUTH_MARKERS

    return re.compile("|".join(re.escape(marker) for marker in _AUTH_MARKERS))


# An API-key header (`x-api-key`), which neither marker set spells with a hyphen.
_KEY_HEADER_RE = re.compile(r"api[-_]?key", re.IGNORECASE)


def _credential_patterns() -> tuple[re.Pattern[str], ...]:
    return (CREDENTIAL_RE, _AUTH_MARKER_RE, _middleware_markers(), _KEY_HEADER_RE)


def _reads_credential(text: str) -> bool:
    return any(pattern.search(text) for pattern in _credential_patterns())


@dataclass(frozen=True)
class OpenRoute:
    """A route outside every path the file's auth middleware checks."""

    label: str
    path: str
    line: int
    handler: str


@dataclass(frozen=True)
class ScopedAuth:
    """A file whose auth middleware checks only some paths, and the routes it leaves out."""

    guards: frozenset[tuple[str, str]]
    line: int
    routes: tuple[OpenRoute, ...]

    def acts(self) -> bool:
        return any(_names_action(route.path, route.handler) for route in self.routes)

    def evidence(self) -> str:
        shown = ", ".join(f"{r.label} (line {r.line})" for r in self.routes[:_ROUTES_SHOWN])
        if len(self.routes) > _ROUTES_SHOWN:
            shown += f" and {len(self.routes) - _ROUTES_SHOWN} more"
        return (f"the auth middleware at line {self.line} checks credentials only for paths "
                f"{_describe(self.guards)}; {shown}: these routes skip the auth check; invert the test "
                "(require auth unless the path is on a short public list), CVE-2026-140348")


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

_PY_HINT_RE = re.compile(r"\bmiddleware\b|\bMiddleware\b|before_request|\bdispatch\b|__call__")
_REQUEST_NAMES = frozenset({"request", "req"})
_DENY_EXCEPTIONS = frozenset({
    "Unauthorized", "Forbidden", "PermissionDenied", "NotAuthenticated", "AuthenticationFailed",
    "HTTPUnauthorized", "HTTPForbidden", "PermissionError",
})
_DENY_STATUS_NAMES = frozenset({"HTTP_401_UNAUTHORIZED", "HTTP_403_FORBIDDEN", "UNAUTHORIZED", "FORBIDDEN"})
_ROUTE_DECORATORS = frozenset({
    "get", "post", "put", "patch", "delete", "head", "options", "api_route", "websocket", "route",
    "custom_route",
})
_ROUTE_CALLS = frozenset({"add_api_route", "add_route", "add_websocket_route", "add_url_rule", "mount"})
_ROUTE_OBJECTS = frozenset({"Route", "WebSocketRoute", "Mount", "Host"})
_ROUTER_FACTORIES = frozenset({"APIRouter", "Blueprint", "Router"})
_ROUTER_INCLUDES = frozenset({"include_router", "register_blueprint"})
_TRANSFORMS = frozenset({"rstrip", "lower", "strip", "casefold"})
_REGEX_CALLS = frozenset({"match", "search", "fullmatch"})
_REGEX_META = set(".^$*+?{}[]\\|()")


def _name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


def _string(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((kw.value for kw in call.keywords if kw.arg == name), None)


class _Consts:
    """Module and class constants that hold literal strings: `EXEMPT_PATHS = {...}`,
    `PREFIXES = ("/api/",)`, read through a name, `self.NAME` or `Class.NAME`."""

    def __init__(self, tree: ast.Module) -> None:
        self.values: dict[str, tuple[str, ...]] = {}
        for node in tree.body:
            self._take(node)
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    self._take(item)

    def _take(self, node: ast.stmt) -> None:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            return
        values = self.literal(node.value)
        if values is None:
            return
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if isinstance(target, ast.Name):
                self.values.setdefault(target.id, values)

    def literal(self, node: ast.AST | None) -> tuple[str, ...] | None:
        if isinstance(node, ast.Call) and _name(node.func) in ("frozenset", "set", "tuple", "list") and node.args:
            node = node.args[0]
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            items = [_string(item) for item in node.elts]
            return tuple(i for i in items if i is not None) if all(i is not None for i in items) else None
        value = _string(node)
        return (value,) if value is not None else None

    def resolve(self, node: ast.AST | None) -> tuple[str, ...] | None:
        values = self.literal(node)
        if values is not None:
            return values
        if isinstance(node, ast.Name):
            return self.values.get(node.id)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            return self.values.get(node.attr)
        return None


class _PathTests:
    """The tests a middleware makes of the request path, read with the locals it binds."""

    def __init__(self, consts: _Consts, locals_: set[str]) -> None:
        self.consts = consts
        self.locals = locals_
        self.exempt: set[str] = set()
        # Keyed by the values' identity, holding them so the id is not reused.
        self._built: dict[tuple[int, str], tuple[tuple[str, ...], frozenset[tuple[str, str]]]] = {}

    def _guards(self, kind: str, values: tuple[str, ...]) -> frozenset[tuple[str, str]]:
        """A constant's values as guards of one kind, built once per constant: a
        constant of k paths tested by m `if`s would otherwise be read m times."""
        key = (id(values), kind)
        found = self._built.get(key)
        if found is None:
            found = (values, frozenset((kind, v) for v in values))
            self._built[key] = found
            if kind == _EXACT:
                self.exempt.update(values)
        return found[1]

    def is_path(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.locals
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            func = node.func
            if func.attr in _TRANSFORMS:
                return self.is_path(func.value)
            if func.attr == "get" and node.args and _string(node.args[0]) == "path":
                return _name(func.value) == "scope"
            return False
        if isinstance(node, ast.Subscript):
            return _name(node.value) == "scope" and _string(node.slice) == "path"
        if isinstance(node, ast.Attribute) and node.attr == "path":
            owner = node.value
            if isinstance(owner, ast.Attribute):
                return owner.attr in ("url", "request")
            return isinstance(owner, ast.Name) and owner.id in _REQUEST_NAMES
        return False

    def atom(self, node: ast.AST) -> tuple[bool, frozenset[tuple[str, str]]] | None:
        """(whether the test holds when the path matches, what it matches), or None."""
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            func = node.func
            if func.attr == "startswith" and node.args and self.is_path(func.value):
                values = self.consts.resolve(node.args[0])
                return (True, self._guards(_PREFIX, values)) if values else None
            if func.attr in _REGEX_CALLS and _name(func.value) == "re" and len(node.args) >= 2:
                return self._regex(func.attr, node.args[0], node.args[1])
            return None
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            op, left, right = node.ops[0], node.left, node.comparators[0]
            if isinstance(op, (ast.In, ast.NotIn)):
                holds = isinstance(op, ast.In)
                value = _string(left)
                if value is not None and self.is_path(right):
                    return holds, frozenset({(_SUBSTRING, value)})
                if self.is_path(left):
                    values = self.consts.resolve(right)
                    if values:
                        return holds, self._guards(_EXACT, values)
                return None
            if isinstance(op, (ast.Eq, ast.NotEq)):
                holds = isinstance(op, ast.Eq)
                for path_side, value_side in ((left, right), (right, left)):
                    value = _string(value_side)
                    if value is not None and self.is_path(path_side):
                        return holds, frozenset({(_EXACT, value)})
        return None

    def _regex(self, how: str, pattern: ast.expr, subject: ast.expr) -> tuple[bool, frozenset[tuple[str, str]]] | None:
        text = _string(pattern)
        if text is None or not self.is_path(subject):
            return None
        if text.startswith("^"):
            text = text[1:]
        elif how == "search":
            return None
        prefix = []
        i = 0
        while i < len(text):
            char = text[i]
            if char == "\\" and i + 1 < len(text) and not text[i + 1].isalnum():
                prefix.append(text[i + 1])
                i += 2
                continue
            if char in _REGEX_META:
                break
            prefix.append(char)
            i += 1
        return (True, frozenset({(_PREFIX, "".join(prefix))})) if prefix else None

    def required(self, node: ast.AST, holds: bool) -> frozenset[tuple[str, str]] | None:
        """The paths a branch taken when `node` is `holds` can be reached on, or None
        when the test does not narrow the path."""
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return self.required(node.operand, not holds)
        if isinstance(node, ast.BoolOp):
            parts = [self.required(value, holds) for value in node.values]
            if isinstance(node.op, ast.And) == holds:
                # Every operand holds: any one that narrows the path narrows the branch.
                return next((part for part in parts if part is not None), None)
            # One operand holds: the branch narrows only if every operand does.
            if all(part is not None for part in parts):
                return frozenset().union(*(p for p in parts if p is not None))
            return None
        atom = self.atom(node)
        if atom is None:
            return None
        positive, guards = atom
        return guards if positive == holds else None


def _locals_of(func: ast.AST, tests: _PathTests) -> None:
    """Names a middleware assigns from the request path, in source order."""
    for node in _statements(func):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if tests.is_path(node.value):
                tests.locals.add(node.targets[0].id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            if tests.is_path(node.value):
                tests.locals.add(node.target.id)


def _statements(func: ast.AST) -> list[ast.stmt]:
    """Every statement in a function, not those of the functions and classes inside it."""
    out: list[ast.stmt] = []
    stack: list[ast.AST] = list(reversed(getattr(func, "body", [])))
    while stack:
        node = stack.pop()
        if not isinstance(node, ast.stmt):
            continue
        out.append(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        children: list[ast.AST] = []
        for field in ("body", "orelse", "finalbody", "handlers"):
            value = getattr(node, field, None)
            if isinstance(value, list):
                for item in value:
                    children.extend(item.body if isinstance(item, ast.ExceptHandler) else [item])
        stack.extend(reversed(children))
    return out


def _expressions(stmt: ast.stmt) -> list[ast.AST]:
    """The nodes of one statement, not of the blocks under it nor of nested functions."""
    out: list[ast.AST] = []
    stack: list[ast.AST] = [stmt]
    while stack:
        node = stack.pop()
        out.append(node)
        for field, value in ast.iter_fields(node):
            if field in ("body", "orelse", "finalbody", "handlers") and node is stmt:
                continue
            items = value if isinstance(value, list) else [value]
            for item in items:
                if isinstance(item, ast.AST) and not isinstance(
                        item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                    stack.append(item)
    return out


def _refuses(stmt: ast.stmt, codes: tuple[int, ...] = (401, 403)) -> bool:
    """Whether a statement answers one of `codes` (401 or 403), or raises an exception named for one."""
    for node in _expressions(stmt):
        if isinstance(node, ast.Constant) and type(node.value) is int and node.value in codes:
            return True
        if isinstance(node, (ast.Name, ast.Attribute)) and _name(node) in _DENY_STATUS_NAMES:
            return True
        if isinstance(node, ast.Raise) and _name(node.exc) in _DENY_EXCEPTIONS:
            return True
    return False


def _self_calls(stmt: ast.stmt) -> list[str]:
    return [node.func.attr for node in _expressions(stmt)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "self"]


class _Reach:
    """Where one middleware function refuses a request: nowhere (`refuses` False),
    everywhere (`guards` None), or only on the paths `guards` names."""

    def __init__(self) -> None:
        self.refuses = False
        self.line = 0
        self._everywhere = False
        self._guards: set[tuple[str, str]] = set()

    @property
    def guards(self) -> frozenset[tuple[str, str]] | None:
        return None if self._everywhere else frozenset(self._guards)

    def add(self, guards: frozenset[tuple[str, str]] | None, line: int) -> None:
        if not self.refuses:
            self.refuses, self.line = True, line
        if guards is None:
            self._everywhere = True
        elif not self._everywhere:
            self._guards.update(guards)


def _reach(func: ast.AST, tests: _PathTests, helpers: dict[str, _Reach]) -> _Reach:
    """Walk a middleware's statements with the path tests in force at each. What narrows
    the path is carried down as the walk goes (the outermost test that narrows it, and its
    line), so each test is read once however many refusals follow it."""
    reach = _Reach()

    def tighten(narrow: tuple[frozenset[tuple[str, str]], int] | None, test: ast.expr, holds: bool) -> tuple[frozenset[tuple[str, str]], int] | None:
        if narrow is not None:
            return narrow
        guards = tests.required(test, holds)
        return (guards, test.lineno) if guards is not None else None

    def block(stmts: list[ast.stmt], narrow: tuple[frozenset[tuple[str, str]], int] | None) -> bool:
        refused = False
        for stmt in stmts:
            if isinstance(stmt, ast.If):
                # `if path.startswith("/api/") and not await self._check(...)`: a refusing
                # helper called in the test refuses there, under the operands before it.
                for name in _self_calls(stmt):
                    helper = helpers.get(name)
                    if helper is None or not helper.refuses:
                        continue
                    local = narrow or _before_call(stmt.test, name, tests)
                    if local is not None:
                        reach.add(local[0], local[1])
                    else:
                        reach.add(helper.guards, helper.line)
                    refused = True
                in_body = block(stmt.body, tighten(narrow, stmt.test, True))
                in_else = block(stmt.orelse, tighten(narrow, stmt.test, False))
                refused = refused or in_body or in_else
                # `if not under("/api"): return await call_next(request)`: what follows runs
                # only when the test failed.
                if _exits(stmt.body) and not in_body:
                    narrow = tighten(narrow, stmt.test, False)
                elif stmt.orelse and _exits(stmt.orelse) and not in_else:
                    narrow = tighten(narrow, stmt.test, True)
                continue
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            # A loop, `with` or `try`: its blocks run under the same tests; its own head
            # (what `_refuses` reads of a compound statement) is read below.
            for field in ("body", "orelse", "finalbody"):
                part = getattr(stmt, field, None)
                if isinstance(part, list) and part:
                    refused = block(part, narrow) or refused
            for handler in getattr(stmt, "handlers", None) or []:
                refused = block(handler.body, narrow) or refused
            if _refuses(stmt):
                reach.add(narrow[0] if narrow else None, narrow[1] if narrow else stmt.lineno)
                refused = True
                continue
            for name in _self_calls(stmt):
                helper = helpers.get(name)
                if helper is None or not helper.refuses:
                    continue
                if narrow is not None:
                    reach.add(narrow[0], narrow[1])
                else:
                    reach.add(helper.guards, helper.line)
                refused = True
        return refused

    block(list(getattr(func, "body", [])), None)
    return reach


def _before_call(test: ast.expr, name: str, tests: _PathTests) -> tuple[frozenset[tuple[str, str]], int] | None:
    """What an `and` test's operands before the one calling `self.<name>` say of the path:
    `and` evaluates the call only when they hold."""
    if not (isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And)):
        return None
    for value in test.values:
        if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == name
               for n in walk_nodes(value)):
            return None
        guards = tests.required(value, True)
        if guards is not None:
            return guards, test.lineno
    return None


def _exits(stmts: list[ast.stmt]) -> bool:
    return bool(stmts) and isinstance(stmts[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break))


@dataclass(frozen=True)
class _Middleware:
    entry: ast.AST
    owner: ast.AST  # the class, or the function itself


def _py_middlewares(tree: ast.Module) -> list[_Middleware]:
    """The functions and classes the file applies as HTTP middleware."""
    registered: set[str] = set()
    classes: list[ast.ClassDef] = []
    found: list[_Middleware] = []
    for node in walk_nodes(tree):
        if isinstance(node, ast.Call):
            name = _name(node.func)
            if name in ("add_middleware", "Middleware") and node.args:
                registered.add(_name(node.args[0]))
            elif isinstance(node.func, ast.Name) and node.args:
                registered.add(node.func.id)
        elif isinstance(node, ast.ClassDef):
            classes.append(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for deco in node.decorator_list:
                target = deco.func if isinstance(deco, ast.Call) else deco
                if not isinstance(target, ast.Attribute):
                    continue
                if target.attr == "middleware" and isinstance(deco, ast.Call) and _string(
                        deco.args[0] if deco.args else None) == "http":
                    found.append(_Middleware(node, node))
                elif target.attr == "before_request":
                    found.append(_Middleware(node, node))
    for cls in classes:
        methods = {item.name: item for item in cls.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))}
        if any(_name(base) == "BaseHTTPMiddleware" for base in cls.bases) and "dispatch" in methods:
            found.append(_Middleware(methods["dispatch"], cls))
            continue
        call = methods.get("__call__")
        if call is not None and len(call.args.args) >= 4 and cls.name in registered:
            found.append(_Middleware(call, cls))
    return found


@dataclass(frozen=True)
class _PyRoute:
    label: str
    path: str
    line: int
    handler: str
    span: ast.AST
    handler_node: ast.AST | None


class _PyRoutes:
    """Route registrations by literal path, with the prefix the file mounts each router at."""

    def __init__(self, tree: ast.Module) -> None:
        self.functions: dict[str, ast.AST] = {}
        routers: dict[str, str | None] = {}
        mounted: dict[str, str] = {}
        pending: list[tuple[str, str, str, int, str, ast.AST, ast.AST | None]] = []
        stack: list[tuple[ast.AST, str]] = [(tree, "")]
        while stack:
            node, prefix = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, node)
                for deco in node.decorator_list:
                    if isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute) \
                            and deco.func.attr in _ROUTE_DECORATORS:
                        path = _string(deco.args[0] if deco.args else _keyword(deco, "path") or _keyword(deco, "rule"))
                        if path is not None:
                            pending.append((_receiver(deco.func), path, _methods(deco), deco.lineno,
                                            node.name, deco, node))
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call) \
                    and _name(node.value.func) in _ROUTER_FACTORIES:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                own = _string(_keyword(node.value, "prefix") or _keyword(node.value, "url_prefix"))
                for target in targets:
                    if isinstance(target, ast.Name):
                        routers[target.id] = own or ""
            elif isinstance(node, ast.Call):
                name = _name(node.func)
                if name in _ROUTER_INCLUDES and node.args:
                    mounted[_name(node.args[0])] = _string(_keyword(node, "prefix") or _keyword(node, "url_prefix")) or ""
                elif name in _ROUTE_OBJECTS or (name in _ROUTE_CALLS and isinstance(node.func, ast.Attribute)):
                    path = _string(node.args[0] if node.args else _keyword(node, "path") or _keyword(node, "rule"))
                    inner = _keyword(node, "routes")
                    if path is not None and name in ("Mount", "Host") and isinstance(inner, (ast.List, ast.Tuple)):
                        for item in inner.elts:
                            stack.append((item, prefix + path))
                        continue
                    if path is not None:
                        receiver = _receiver(node.func) if isinstance(node.func, ast.Attribute) else ""
                        handler = _endpoint(node)
                        methods = "*" if name in ("Mount", "mount", "Host") else _methods(node)
                        pending.append((receiver, prefix + path, methods, node.lineno, handler, node, None))
            for child in ast.iter_child_nodes(node):
                stack.append((child, prefix))
        self.routes: list[_PyRoute] = []
        for receiver, path, methods, line, handler, span, handler_node in pending:
            if receiver in routers:
                if receiver not in mounted:
                    continue
                path = mounted[receiver] + (routers[receiver] or "") + path
            label = path if methods == "*" else f"{methods} {path}"
            self.routes.append(_PyRoute(label, path, line, handler, span,
                                        handler_node or self.functions.get(handler)))
        self.routes.sort(key=lambda r: (r.line, r.path))


def _receiver(func: ast.Attribute) -> str:
    return _name(func.value)


def _endpoint(call: ast.Call) -> str:
    value = _keyword(call, "endpoint") or _keyword(call, "view_func") or (call.args[1] if len(call.args) > 1 else None)
    return _name(value) if isinstance(value, (ast.Name, ast.Attribute)) else ""


def _methods(call: ast.Call) -> str:
    if isinstance(call.func, ast.Attribute) and call.func.attr in ("get", "post", "put", "patch", "delete", "head",
                                                                 "options", "websocket"):
        return call.func.attr.upper()
    value = _keyword(call, "methods")
    if value is None and isinstance(call.func, ast.Attribute) and call.func.attr == "custom_route" \
            and len(call.args) > 1:
        value = call.args[1]
    if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        names = [_string(item) for item in value.elts]
        if all(n is not None for n in names) and names:
            return "/".join(n.upper() for n in names if n is not None)
    return "WS" if _name(call.func) in ("WebSocketRoute", "add_websocket_route") else "GET"


def _py_scoped(tree: ast.Module, text: str) -> ScopedAuth | None:
    middlewares = _py_middlewares(tree)
    if not middlewares:
        return None
    consts = _Consts(tree)
    lines = _Lines(text)
    credentials = PatternSpans(_credential_patterns(), text)
    guards: set[tuple[str, str]] = set()
    exempt: set[str] = set()
    line = 0
    for middleware in middlewares:
        if not credentials.within(*lines.span(middleware.owner)):
            continue
        helpers: dict[str, _Reach] = {}
        if isinstance(middleware.owner, ast.ClassDef):
            for item in middleware.owner.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item is not middleware.entry \
                        and item.name != "__init__":
                    tests = _PathTests(consts, set())
                    _locals_of(item, tests)
                    helpers[item.name] = _reach(item, tests, {})
                    exempt |= tests.exempt
        tests = _PathTests(consts, set())
        _locals_of(middleware.entry, tests)
        reach = _reach(middleware.entry, tests, helpers)
        exempt |= tests.exempt
        if not reach.refuses:
            continue
        found = reach.guards
        if found is None:
            return None  # a middleware that refuses on every path covers the file
        guards.update(found)
        line = line or reach.line
    if not guards:
        return None
    routes = _PyRoutes(tree)
    covers = _Covers(frozenset(guards))
    open_routes: list[OpenRoute] = []
    for route in routes.routes:
        if covers(route.path) or route.path in exempt or _is_public(route.path):
            continue
        if credentials.within(*lines.span(route.span)):
            continue
        if route.handler_node is not None and credentials.within(*lines.span(route.handler_node)):
            continue
        open_routes.append(OpenRoute(route.label, route.path, route.line, route.handler))
    if not open_routes:
        return None
    return ScopedAuth(frozenset(guards), line, tuple(open_routes))


# ---------------------------------------------------------------------------
# TS/JS
# ---------------------------------------------------------------------------

_JS_HINT_RE = re.compile(r"\.\s*use\s*\(")
_JS_ROUTER_FACTORIES = frozenset({"express.Router", "Router"})
_JS_IF_RE = re.compile(r"(?<![\w$.])if\s*\(")
_JS_ELSE_RE = re.compile(r"\s*else\b")
_JS_DENY_RE = re.compile(r"(?<![\w$.])40[13](?![\w$.])")
_JS_FUNCTION_RE = re.compile(r"\s*(?:async\s+)?(?:function\b|\([^()]{0,200}\)\s*=>|[A-Za-z_$][\w$]*\s*=>)")
_JS_PATH_RE = r"(?:[A-Za-z_$][\w$]*\s*\.\s*)*(?:path|url|originalUrl|pathname)"
_JS_LITERAL_RE = r"""(?:"[^"\\\n]{0,200}"|'[^'\\\n]{0,200}'|`[^`\\$\n]{0,200}`)"""
_CONDITION_LONGEST = 600
_ARG_WINDOW = 200
# An inline middleware longer than this is not read: a real one is short, and inline
# middleware nested inside inline middleware would otherwise be read once per level.
_INLINE_LONGEST = 4_000
_JS_NAME_RE = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*(?![\w$])")


@lru_cache(maxsize=1)
def _js_path_atoms() -> list[tuple[re.Pattern[str], str]]:
    path = _JS_PATH_RE
    lit = _JS_LITERAL_RE
    return [
        (re.compile(rf"^(?:{path})\s*\.\s*startsWith\s*\(\s*({lit})\s*\)$"), _PREFIX),
        (re.compile(rf"^(?:{path})\s*\.\s*includes\s*\(\s*({lit})\s*\)$"), _SUBSTRING),
        (re.compile(rf"^(?:{path})\s*===?\s*({lit})$"), _EXACT),
        (re.compile(rf"^({lit})\s*===?\s*(?:{path})$"), _EXACT),
        (re.compile(rf"^(?:{path})\s*!==?\s*({lit})$"), "not-" + _EXACT),
        (re.compile(rf"^/\^((?:\\/|[\w-])+)[^/]*/[a-z]*\s*\.\s*test\s*\(\s*(?:{path})\s*\)$"), "regex"),
    ]


class _JsCondition:
    """A JS condition parsed into `!`, `&&`, `||` and atoms, read for path tests."""

    def __init__(self, text: str, locals_: frozenset[str]) -> None:
        self.tokens = self._tokens(text)
        self.at = 0
        self.atoms = _js_path_atoms()
        self.locals = locals_

    @staticmethod
    def _tokens(text: str) -> list[str]:
        tokens: list[str] = []
        i, n, atom = 0, len(text), []
        depth = 0
        while i < n:
            char = text[i]
            if char in "\"'`":
                end = text.find(char, i + 1)
                end = n if end < 0 else end + 1
                atom.append(text[i:end])
                i = end
                continue
            two = text[i:i + 2]
            if depth == 0 and two in ("&&", "||"):
                tokens.extend(["".join(atom).strip(), two])
                atom = []
                i += 2
                continue
            if char == "(" and depth == 0 and not "".join(atom).strip():
                tokens.append("(")
                i += 1
                continue
            if char == ")" and depth == 0:
                if "".join(atom).strip():
                    tokens.append("".join(atom).strip())
                    atom = []
                tokens.append(")")
                i += 1
                continue
            if char == "!" and depth == 0 and not "".join(atom).strip() and text[i + 1:i + 2] != "=":
                tokens.append("!")
                i += 1
                continue
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            atom.append(char)
            i += 1
        if "".join(atom).strip():
            tokens.append("".join(atom).strip())
        return [t for t in tokens if t]

    def required(self, holds: bool) -> frozenset[tuple[str, str]] | None:
        try:
            node = self._or()
        except IndexError:
            return None
        if self.at != len(self.tokens):
            return None
        return self._required(node, holds)

    def _peek(self) -> str | None:
        return self.tokens[self.at] if self.at < len(self.tokens) else None

    def _or(self) -> tuple:
        parts = [self._and()]
        while self._peek() == "||":
            self.at += 1
            parts.append(self._and())
        return ("or", parts) if len(parts) > 1 else parts[0]

    def _and(self) -> tuple:
        parts = [self._not()]
        while self._peek() == "&&":
            self.at += 1
            parts.append(self._not())
        return ("and", parts) if len(parts) > 1 else parts[0]

    def _not(self) -> tuple:
        token = self.tokens[self.at]
        if token == "!":
            self.at += 1
            return ("not", self._not())
        if token == "(":
            self.at += 1
            inner = self._or()
            if self._peek() != ")":
                raise IndexError
            self.at += 1
            return inner
        self.at += 1
        return ("atom", token)

    def _atom(self, text: str) -> tuple[bool, frozenset[tuple[str, str]]] | None:
        if self.locals:
            # A local assigned from the path reads as the path.
            text = _JS_NAME_RE.sub(lambda m: "req.path" if m.group(0) in self.locals else m.group(0), text)
        for pattern, kind in self.atoms:
            m = pattern.match(text)
            if m is None:
                continue
            value = m.group(1)
            if kind == "regex":
                return True, frozenset({(_PREFIX, value.replace("\\/", "/"))})
            value = value[1:-1]
            if kind == "not-" + _EXACT:
                return False, frozenset({(_EXACT, value)})
            return True, frozenset({(kind, value)})
        return None

    def _required(self, node: tuple, holds: bool) -> frozenset[tuple[str, str]] | None:
        kind = node[0]
        if kind == "not":
            return self._required(node[1], not holds)
        if kind in ("and", "or"):
            parts = [self._required(part, holds) for part in node[1]]
            if (kind == "and") == holds:
                return next((part for part in parts if part is not None), None)
            if all(part is not None for part in parts):
                return frozenset().union(*(p for p in parts if p is not None))
            return None
        atom = self._atom(node[1])
        if atom is None:
            return None
        positive, guards = atom
        return guards if positive == holds else None


_JS_LOCAL_RE = re.compile(rf"(?<![\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*{_JS_PATH_RE}\b(?!\s*\()")


# A statement without braces is read this far for its end: `if (a) if (b) ... x;` would
# otherwise be read once per `if`.
_STATEMENT_LONGEST = 2_000


def _js_statement_end(index: CodeIndex, at: int, limit: int, known: dict[int, int] | None = None) -> int:
    """Where the statement starting at `at` ends: its `{` block's `}`, or its `;` or line
    end, read for at most `_STATEMENT_LONGEST` characters. With `known`, the ends found so
    far by where each statement starts: read from the last `if` back, `if (a) if (b) x;`
    stops at the inner statement, whose end is the outer one's too."""
    text = index.text
    while at < limit and text[at].isspace():
        at += 1
    if at < limit and text[at] == "{":
        return index.close.get(at, limit) + 1
    if known is not None and at in known:
        return known[at]
    start, limit = at, min(limit, at + _STATEMENT_LONGEST)
    end = at
    result = None
    while end < limit and text[end] not in ";\n":
        if known is not None and end != start and end in known:
            result = known[end]
            break
        if text[end] in "([{" and end in index.close:
            end = index.close[end]
        end += 1
    if result is None:
        result = min(end + 1, limit)
    if known is not None:
        known[start] = result
    return result


def _js_inline_reach(index: CodeIndex, start: int, end: int) -> _Reach:
    """Where an inline middleware's 401 or 403 is reached: under which path tests."""
    text = index.text
    reach = _Reach()
    denies = [m.start() for m in _JS_DENY_RE.finditer(text, start, end) if index.in_code(m.start())]
    if not denies:
        return reach
    locals_ = frozenset(m.group(1) for m in _JS_LOCAL_RE.finditer(text, start, end) if index.in_code(m.start()))
    ifs: list[tuple[int, int, int, int, int, int]] = []
    for m in _JS_IF_RE.finditer(text, start, end):
        if not index.in_code(m.start()):
            continue
        paren = m.end() - 1
        close = index.close.get(paren)
        if close is None or close >= end:
            continue
        body_end = _js_statement_end(index, close + 1, end)
        else_end = body_end
        tail = _JS_ELSE_RE.match(text, body_end, end)
        if tail is not None:
            else_end = _js_statement_end(index, tail.end(), end)
        brace = index.block_of.get(paren, -1)
        outer_end = index.close.get(brace, end) if brace >= 0 else end
        ifs.append((paren, close, body_end, else_end, outer_end, index.line_of(m.start())))
    for deny in denies:
        context: list[tuple[int, int, bool, int]] = []
        for paren, close, body_end, else_end, outer_end, line in ifs:
            if close < deny < body_end:
                context.append((paren, close, True, line))
            elif body_end <= deny < else_end:
                context.append((paren, close, False, line))
            elif else_end <= deny < outer_end and body_end == else_end:
                body = text[close + 1:body_end]
                if "next" in body and "return" in body and not _JS_DENY_RE.search(body):
                    context.append((paren, close, False, line))
        guards: frozenset[tuple[str, str]] | None = None
        guard_line = index.line_of(deny)
        for paren, close, holds, line in sorted(context):
            condition = text[paren + 1:close]
            if len(condition) > _CONDITION_LONGEST:
                continue
            guards = _JsCondition(condition, locals_).required(holds)
            if guards is not None:
                guard_line = line
                break
        reach.add(guards, guard_line)
    return reach


def _js_scoped(text: str) -> ScopedAuth | None:
    index = CodeIndex(text)
    from .mcp_middleware import _EXPRESS_HEAD_RE

    bound: dict[str, str] = {}
    for m in _JS_BIND_RE.finditer(text):
        if m.group(2) in _JS_APP_FACTORIES and index.in_code(m.start()):
            bound[m.group(1)] = m.group(2)
    routers = {name for name, factory in bound.items() if factory in _JS_ROUTER_FACTORIES}
    calls = find_calls(index, _EXPRESS_HEAD_RE)
    prefixes: dict[str, str] = {name: "" for name, factory in bound.items() if factory not in _JS_ROUTER_FACTORIES}
    uses = [c for c in calls if c.method == "use"]
    for _ in range(3):
        for call in uses:
            spans = [s for s in call.args if s[0] < s[1]]
            if not spans or spans[-1][1] - spans[-1][0] > 80 or _prefix_of(call.receiver, prefixes, routers) is None:
                continue
            last = text[spans[-1][0]:spans[-1][1]].strip()
            if last in routers and last not in prefixes:
                path = index.string_literal(*spans[0])
                prefixes[last] = (_prefix_of(call.receiver, prefixes, routers) or "") + (_norm(path) or "")
    credentials = PatternSpans(_credential_patterns(), text)
    mounts = _Mounts()
    inline_guards: set[tuple[str, str]] = set()
    scoped: set[str] = set()
    line = 0
    for call in uses:
        base = _prefix_of(call.receiver, prefixes, routers)
        spans = [s for s in call.args if s[0] < s[1]]
        if base is None or not spans:
            continue
        path = index.string_literal(*spans[0])
        mount = base + (_norm(path) or "") if path is not None else (base or None)
        for s in spans[1:] if path is not None else spans:
            head = text[s[0]:min(s[1], s[0] + _ARG_WINDOW)]
            if _JS_FUNCTION_RE.match(head):
                if s[1] - s[0] > _INLINE_LONGEST or not credentials.within(s[0], s[1]):
                    continue
                reach = _js_inline_reach(index, s[0], s[1])
                found = reach.guards
                if not reach.refuses:
                    continue
                if found is None:
                    mounts.add(mount)
                    continue
                inline_guards.update(
                    (kind, (mount or "") + value if kind != _SUBSTRING else value) for kind, value in found)
                line = line or reach.line
                continue
            lead = _lead(index, s)
            if _names_credential(lead) or _reads_credential(head):
                if mount is not None:
                    line = line or index.line_of(call.start)
                    scoped.add(mount)
                mounts.add(mount)
    if not line:
        return None
    guards = frozenset((_PREFIX, p) for p in scoped) | frozenset(inline_guards)
    inline_cover = _Covers(frozenset(inline_guards))
    open_routes: list[OpenRoute] = []
    for call in calls:
        if call.method == "use":
            continue
        base = _prefix_of(call.receiver, prefixes, routers)
        spans = [s for s in call.args if s[0] < s[1]]
        if base is None or len(spans) < 2:
            continue
        path = index.string_literal(*spans[0])
        if path is None:
            continue
        full = base + path
        if mounts.cover(full) or inline_cover(full) or _is_public(full):
            continue
        if any(_names_credential(_lead(index, s)) for s in spans[1:-1]):
            continue
        if credentials.within(spans[1][0], spans[-1][1]):
            continue
        handler = _lead(index, spans[-1])
        method = call.method.upper() if call.method != "all" else "ALL"
        open_routes.append(OpenRoute(f"{method} {full}", full, index.line_of(call.start), handler))
    if not open_routes:
        return None
    return ScopedAuth(guards, line, tuple(sorted(open_routes, key=lambda r: (r.line, r.path))))


def _norm(path: str | None) -> str | None:
    """A mount path as Express and Hono match it: `/api/*` and `/api/` mount `/api`."""
    if path is None:
        return None
    path = path.rstrip("*")
    return path.rstrip("/") if len(path) > 1 else path


def _prefix_of(receiver: str, prefixes: dict[str, str], routers: set[str]) -> str | None:
    """The path a receiver's routes start at: "" for an app, a router's mount path, or
    None for a router the file does not mount (or a receiver it does not know)."""
    if receiver in prefixes:
        return prefixes[receiver]
    if receiver in routers:
        return None
    return "" if receiver.rpartition(".")[2] in _JS_APP_NAMES - {"router"} else None


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

_PY_SUFFIXES = (".py",)
_JS_SUFFIXES = (".ts", ".tsx", ".js", ".mjs", ".cjs")


def scoped_auth(path: Path, text: str) -> ScopedAuth | None:
    """The file's prefix-scoped auth middleware and the routes it leaves out, or None.

    Args:
        path: The file, for a refusal to be filed against.
        text: Its source.

    Returns:
        A ScopedAuth when an auth middleware refuses requests only under some paths and
        the file registers a route outside them; None otherwise.
    """
    suffix = path.suffix.lower()
    if suffix in _PY_SUFFIXES:
        if not _PY_HINT_RE.search(text):
            return None
        try:
            tree = parse_python(text, path)
        except (SyntaxError, ValueError):
            return None
        with refusing_overflow(path):
            return walk_tree(_py_scoped, tree, text)
        return None
    if suffix in _JS_SUFFIXES:
        if not _JS_HINT_RE.search(text):
            return None
        return _js_scoped(text)
    return None


def finding_severity_is_critical(found: ScopedAuth, text: str) -> bool:
    """CRITICAL when an open route names an action, or the listener binds beyond loopback."""
    return found.acts() or binds_beyond_loopback(text)


def opens_mcp_route(path: Path, text: str, is_mcp_route: Callable[[str], bool]) -> bool:
    """Whether a prefix-scoped auth middleware leaves an MCP route open, for
    AAK-MCP-HTTP-NOAUTH-SERVER-001: its auth marker then speaks for other paths only.

    Args:
        path: The file.
        text: Its source.
        is_mcp_route: A callable taking a route path and answering whether it is MCP's.
    """
    found = scoped_auth(path, text)
    if found is None:
        return False
    return any(is_mcp_route(route.path) for route in found.routes)


__all__ = ["RULE_ID", "OpenRoute", "ScopedAuth", "finding_severity_is_critical", "opens_mcp_route", "scoped_auth"]
