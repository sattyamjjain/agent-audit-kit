"""Database-login authentication, password-free pg_hba.conf lines, and AIDB's MCP endpoint.

CVE-2026-141488 (AIDB 7.7.0 to 7.8.0, CWE-305): the AIDB MCP endpoint (`edb-endpoints`)
authenticated each request by opening a Postgres connection with the HTTP Basic user name and
password the MCP client sent, over the server's Unix socket, as the operating system user that
runs Postgres. Where a `pg_hba.conf` line that matches that connection does not check a password
(`peer`, `trust`, `ident`), Postgres admitted the connection whatever password was sent, and the
endpoint took the request as authenticated: any caller ran SQL as the role, a superuser on the
common `local all postgres peer` line. 7.9.0 checks which method admitted the connection and
closes it unless the method checked a password. Three rules read the two halves:

* **AAK-MCP-DB-LOGIN-AUTH-001** reads Python server code, by its syntax tree. A **credential** is
  a request's header (`.headers` on `request`, `req`, `conn`, `websocket`, `ws` or
  `self.request`), its `authorization` or `auth`, a credential field (`user`, `username`,
  `password`, ...) of its body or form, or a handler parameter typed `HTTPBasicCredentials` or
  defaulting to `Depends(...)` on an `HTTPBasic()` instance. It is carried by assignment
  (unpacking included), by any expression built from it (`base64.b64decode`, `.decode`,
  `.split`, `.partition`, a slice, an f-string, a call on it) and through functions defined in
  the same file (what they return, and what they do with an argument that carries one). It fires
  where one reaches a database connect call (`psycopg.connect`, `psycopg2.connect`,
  `asyncpg.connect` / `create_pool`, `psycopg_pool.ConnectionPool` / `AsyncConnectionPool`,
  SQLAlchemy `create_engine` / `create_async_engine`), so the connect succeeding is what decides
  who the caller is. It stands down when the function verified a credential first: a call whose
  name says so (`compare_digest`, `checkpw`, `check_password`, `verify...`, `authenticate...`,
  `jwt.decode`, `decode_token`) or a same-file function that does, or an `==` / `!=` comparison
  of a credential. One finding per file.
* **AAK-PG-HBA-NOPASS-001** reads `pg_hba.conf` (and `*.hba`, `pg_hba*.conf`), `pg_hba` lines in
  a YAML file that names `pg_hba` / `pgHba` (CloudNativePG's `postgresql.pg_hba`, Bitnami's
  `pgHbaConfiguration`, Zalando's `patroni.pg_hba`), and `POSTGRES_HOST_AUTH_METHOD=trust` in a
  compose file, Dockerfile, `.env` file or shell script (the official image writes
  `host all all all trust` for it). Each line is read on its own (first-match order across lines
  is not modelled): `trust` on a `host*` line from beyond loopback is CRITICAL, any other `trust`
  HIGH, `peer` / `ident` MEDIUM; every one of them is CRITICAL when AAK-MCP-DB-LOGIN-AUTH-001
  fires in the same project, and names that file.
* **AAK-MCP-AIDB-CVE-2026-141488-001** reads the AIDB version a project states: `CREATE EXTENSION
  aidb ... VERSION '<v>'` and `ALTER EXTENSION aidb UPDATE [TO '<v>']` in `.sql` files and in
  migration files, and EDB's `edb-<pg|as|postgresextended->N-aidb` packages (the names EDB's
  install page gives) with a pinned version in Dockerfiles, shell scripts and YAML. A version
  from 7.7.0 below 7.9.0 is CRITICAL, MEDIUM when the project turns the endpoint off
  (`edb.endpoints_mcp_enabled = off`); `aidb` with no version is MEDIUM unless the project turns
  the endpoint off.

Every reader is a single pass over its file, line by line or one walk of the syntax tree; each
function is re-read at most `_ROUNDS` times while same-file summaries settle.
"""

from __future__ import annotations

import ast
import bisect
import heapq
import ipaddress
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

from agent_audit_kit.models import Finding, Severity

from ._helpers import (
    CONFIG_MAX_BYTES,
    SOURCE_MAX_BYTES,
    kept_dirs,
    make_finding,
    parse_python,
    read_text_capped,
    refusing_overflow,
    walk_tree,
)
from ._http_routes import TEST_FILE_RE

LOGIN_RULE = "AAK-MCP-DB-LOGIN-AUTH-001"
HBA_RULE = "AAK-PG-HBA-NOPASS-001"
AIDB_RULE = "AAK-MCP-AIDB-CVE-2026-141488-001"
_CVE = "CVE-2026-141488"
_ROUNDS = 3

# ---- AAK-MCP-DB-LOGIN-AUTH-001 ---------------------------------------------------------------

_CONNECT_HINT_RE = re.compile(r"\b(?:psycopg2?|asyncpg|psycopg_pool|create_engine|create_async_engine)\b")
_CRED_HINT_RE = re.compile(r"(?i)authorization|httpbasic|\.auth\b|password|headers")
_REQUEST_NAMES = frozenset({"request", "req", "conn", "connection", "websocket", "ws"})
_BODY_ATTRS = frozenset({"form", "POST", "json", "args", "query_params", "data", "values", "body"})
_BODY_CALLS = frozenset({"json", "get_json", "form", "body"})
_CRED_KEYS = frozenset({
    "user", "username", "user_name", "login", "role", "password", "passwd", "pwd", "pass",
    "db_user", "db_password", "pg_user", "pg_password",
})
# Fully qualified connect calls whose arguments decide the login.
_SINKS = frozenset({
    "psycopg.connect", "psycopg.Connection.connect", "psycopg.AsyncConnection.connect",
    "psycopg2.connect", "asyncpg.connect", "asyncpg.create_pool",
    "psycopg_pool.ConnectionPool", "psycopg_pool.AsyncConnectionPool",
    "sqlalchemy.create_engine", "sqlalchemy.ext.asyncio.create_async_engine",
})
_SINK_MODULES = frozenset({"psycopg", "psycopg2", "asyncpg", "psycopg_pool", "sqlalchemy", "sqlalchemy.ext.asyncio"})
_VERIFY_RE = re.compile(
    r"(?i)^(?:compare_digest|checkpw|check_password(?:_hash)?|verify\w*|\w*_verify\w*|authenticate\w*|"
    r"decode_token|validate_(?:token|password|credentials)|check_auth\w*)$"
)
_UNAUTHORIZED_RE = re.compile(r"HTTP_40[13]|Unauthori[sz]ed|Forbidden|PermissionDenied")
_MAX_ORIGINS = 8


def _cap(origins: frozenset) -> frozenset:
    """Keep a value's origins to `_MAX_ORIGINS`, so a long chain of unions stays linear."""
    if len(origins) <= _MAX_ORIGINS:
        return origins
    return frozenset(sorted(origins, key=repr)[:_MAX_ORIGINS])

# A taint origin is a tuple: ("src", line, what) for a credential read here, ("param", index) for a
# function's argument, ("body",) for a request body; a value carries a frozenset of them.


@dataclass
class _Summary:
    """What a same-file function does with its arguments and returns, as callers see it."""

    returns: frozenset = frozenset()          # origins its return value carries
    sinks: dict = field(default_factory=dict)  # param index -> (connect line, connect name)
    verifies: bool = False                    # it verifies a credential it was given


@dataclass
class _Hit:
    source: tuple            # ("src", line, what)
    sink_line: int
    sink_name: str
    call_line: int           # where the handler calls in (the sink line when direct)
    refused_line: int | None  # an `except` around the call that answers 401/403


class _Module:
    """One file's imports, functions and summaries."""

    def __init__(self, tree: ast.Module) -> None:
        self.aliases: dict[str, str] = {}
        self.basic_instances: set[str] = set()
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.methods: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        for node in tree.body:
            self._top(node)
        for sub in ast.walk(tree):
            if isinstance(sub, (ast.Import, ast.ImportFrom)):
                self._import(sub)
            elif isinstance(sub, ast.ClassDef):
                for item in sub.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.methods.setdefault(item.name, item)
        self.summaries: dict[int, _Summary] = {}
        self.tries: dict[int, list[tuple[int, int, int | None]]] = {}
        self._index_tries(tree)

    def _index_tries(self, tree: ast.Module) -> None:
        """Each function's `try` blocks, by the lines their bodies span and the line of an `except`
        that answers 401/403: one post-order pass over the tree, whatever the nesting."""
        refuses: dict[int, bool] = {}
        order: list[tuple[ast.AST, ast.AST | None]] = []
        stack: list[tuple[ast.AST, ast.AST | None]] = [(tree, None)]
        while stack:
            node, owner = stack.pop()
            order.append((node, owner))
            inner = node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else owner
            stack.extend((child, inner) for child in ast.iter_child_nodes(node))
        for node, owner in reversed(order):
            own = (isinstance(node, ast.Constant) and node.value in (401, 403)) or (
                isinstance(node, ast.Name) and bool(_UNAUTHORIZED_RE.search(node.id))) or (
                isinstance(node, ast.Attribute) and bool(_UNAUTHORIZED_RE.search(node.attr)))
            refuses[id(node)] = own or any(refuses.get(id(c), False) for c in ast.iter_child_nodes(node))
            if isinstance(node, ast.Try) and node.body and owner is not None:
                refused = next((h.lineno for h in node.handlers if refuses.get(id(h))), None)
                end = getattr(node.body[-1], "end_lineno", node.body[-1].lineno) or node.body[-1].lineno
                self.tries.setdefault(id(owner), []).append((node.body[0].lineno, end, refused))

    def _top(self, node: ast.stmt) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.functions.setdefault(node.name, node)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if _call_name(node.value.func).endswith("HTTPBasic"):
                self.basic_instances.update(t.id for t in node.targets if isinstance(t, ast.Name))

    def _import(self, node: ast.Import | ast.ImportFrom) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                self.aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
        elif node.module and node.level == 0:
            for alias in node.names:
                self.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    def qualified(self, func: ast.expr) -> str:
        """The dotted name a call's function resolves to through the file's imports."""
        parts: list[str] = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        if not isinstance(func, ast.Name):
            return ""
        head = self.aliases.get(func.id, func.id)
        return ".".join([head, *reversed(parts)])

    def local(self, func: ast.expr) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        """The same-file function a call reaches: a module function, or `self.`/`cls.` a method."""
        if isinstance(func, ast.Name):
            return self.functions.get(func.id)
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in ("self", "cls"):
            return self.methods.get(func.attr)
        return None


def _call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _is_request(node: ast.expr) -> bool:
    if isinstance(node, ast.Name):
        return node.id in _REQUEST_NAMES
    if isinstance(node, ast.Attribute):
        return node.attr == "request" and isinstance(node.value, ast.Name) and node.value.id == "self"
    if isinstance(node, ast.Call):
        return "request" in _call_name(node.func).lower()
    if isinstance(node, ast.Await):
        return _is_request(node.value)
    return False


def _const_key(node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


class _Function:
    """Reads one function's statements in order, carrying credential origins."""

    def __init__(self, module: _Module, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.module = module
        self.env: dict[str, frozenset] = {}
        self.returns: set = set()
        self.sinks: dict = {}
        self.hits: list[_Hit] = []
        self.verified_at: int | None = None
        self.verifies_param = False
        args = fn.args
        params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        defaults = [None] * (len(args.posonlyargs) + len(args.args) - len(args.defaults)) + list(args.defaults)
        defaults += list(args.kw_defaults)
        for index, (param, default) in enumerate(zip(params, defaults)):
            origins: set[tuple] = {("param", index)}
            if self._basic_param(param, default):
                origins.add(("src", param.lineno, "HTTP Basic credentials"))
            self.env[param.arg] = frozenset(origins)
        for stmt in fn.body:
            self._stmt(stmt)
        self._resolve_refusals(module.tries.get(id(fn), []))

    def _basic_param(self, param: ast.arg, default: ast.expr | None) -> bool:
        if param.annotation is not None and "HTTPBasicCredentials" in ast.dump(param.annotation):
            return True
        if isinstance(default, ast.Call) and _call_name(default.func) == "Depends" and default.args:
            inner = default.args[0]
            if isinstance(inner, ast.Name) and inner.id in self.module.basic_instances:
                return True
            if isinstance(inner, ast.Call) and _call_name(inner.func).endswith("HTTPBasic"):
                return True
        return False

    def _resolve_refusals(self, tries: list[tuple[int, int, int | None]]) -> None:
        """Give each hit the `except` around its call that answers 401/403: one sweep over the
        function's refusing `try` blocks and its hits, both sorted by line."""
        spans = sorted((start, end, refused) for start, end, refused in tries if refused)
        if not spans or not self.hits:
            return
        active: list[tuple[int, int]] = []   # a heap of (-end line, refusing line)
        index = 0
        for hit in sorted(self.hits, key=lambda h: h.call_line):
            while index < len(spans) and spans[index][0] <= hit.call_line:
                heapq.heappush(active, (-spans[index][1], spans[index][2] or 0))
                index += 1
            while active and -active[0][0] < hit.call_line:
                heapq.heappop(active)
            if active:
                hit.refused_line = active[0][1]

    # -- statements --

    def _stmt(self, stmt: ast.stmt) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(stmt, ast.Assign):
            value = self.eval(stmt.value)
            for target in stmt.targets:
                self._bind(target, value)
        elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
            if stmt.value is not None:
                value = self.eval(stmt.value)
                if isinstance(stmt, ast.AugAssign):
                    value = _cap(value | self.eval(stmt.target))
                self._bind(stmt.target, value)
        elif isinstance(stmt, ast.Return):
            if stmt.value is not None and len(self.returns) < _MAX_ORIGINS:
                self.returns |= self.eval(stmt.value)
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._bind(stmt.target, self.eval(stmt.iter))
            self._block(stmt.body)
            self._block(stmt.orelse)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                value = self.eval(item.context_expr)
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, value)
            self._block(stmt.body)
        elif isinstance(stmt, (ast.If, ast.While)):
            self.eval(stmt.test)
            self._block(stmt.body)
            self._block(stmt.orelse)
        elif isinstance(stmt, ast.Try) or type(stmt).__name__ == "TryStar":
            self._block(stmt.body)  # type: ignore[attr-defined]
            for handler in stmt.handlers:  # type: ignore[attr-defined]
                self._block(handler.body)
            self._block(stmt.orelse)  # type: ignore[attr-defined]
            self._block(stmt.finalbody)  # type: ignore[attr-defined]
        elif isinstance(stmt, ast.Expr):
            self.eval(stmt.value)
        elif isinstance(stmt, ast.Raise) and stmt.exc is not None:
            self.eval(stmt.exc)
        elif type(stmt).__name__ == "Match":
            self.eval(stmt.subject)  # type: ignore[attr-defined]
            for case in stmt.cases:  # type: ignore[attr-defined]
                self._block(case.body)

    def _block(self, body: list[ast.stmt]) -> None:
        for stmt in body:
            self._stmt(stmt)

    def _bind(self, target: ast.expr, value: frozenset) -> None:
        if isinstance(target, ast.Name):
            self.env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind(element, value)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, value)
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
            self.env[f"self.{target.attr}"] = value

    # -- expressions --

    def eval(self, node: ast.expr) -> frozenset:
        if isinstance(node, ast.Name):
            return self.env.get(node.id, frozenset())
        if isinstance(node, ast.Constant):
            return frozenset()
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "self" and f"self.{node.attr}" in self.env:
                return self.env[f"self.{node.attr}"]
            if node.attr in ("authorization", "auth") and _is_request(node.value):
                return frozenset({("src", node.lineno, f"the request's `{node.attr}`")})
            return self.eval(node.value)
        if isinstance(node, ast.Subscript):
            return self._subscript(node)
        if isinstance(node, ast.Call):
            return self._call(node)
        if isinstance(node, ast.Compare):
            parts = [self.eval(node.left), *(self.eval(c) for c in node.comparators)]
            if any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops) and any(parts):
                self._verified(node.lineno, parts)
            return frozenset()
        if isinstance(node, ast.NamedExpr):
            value = self.eval(node.value)
            self._bind(node.target, value)
            return value
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return frozenset()
        out: frozenset = frozenset()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                out = _cap(out | self.eval(child))
        return out

    def _subscript(self, node: ast.Subscript) -> frozenset:
        key = _const_key(node.slice)
        base = node.value
        if isinstance(base, ast.Attribute) and base.attr == "headers" and _is_request(base.value):
            return frozenset({("src", node.lineno, f"the request header `{key or '?'}`")})
        if key and key.lower() in _CRED_KEYS and self._is_body(base):
            return frozenset({("src", node.lineno, f"the request body's `{key}`")})
        self.eval(node.slice)
        return self.eval(base)

    def _is_body(self, node: ast.expr) -> bool:
        if isinstance(node, ast.Await):
            node = node.value
        if isinstance(node, ast.Attribute):
            return node.attr in _BODY_ATTRS and _is_request(node.value)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            return node.func.attr in _BODY_CALLS and _is_request(node.func.value)
        if isinstance(node, ast.Name):
            return any(origin[0] == "body" for origin in self.env.get(node.id, ()))
        return False

    def _call(self, node: ast.Call) -> frozenset:
        func = node.func
        args = [self.eval(arg) for arg in node.args] + [self.eval(kw.value) for kw in node.keywords]
        carried = _cap(frozenset().union(*args)) if args else frozenset()
        # A header read: request.headers.get(...)
        if isinstance(func, ast.Attribute) and func.attr == "get" and isinstance(func.value, ast.Attribute):
            if func.value.attr == "headers" and _is_request(func.value.value):
                key = _const_key(node.args[0]) if node.args else None
                return frozenset({("src", node.lineno, f"the request header `{key or '?'}`")})
        # A credential field of a body: (await request.json()).get("password"), body.get("user")
        if isinstance(func, ast.Attribute) and func.attr == "get" and node.args:
            key = _const_key(node.args[0])
            if key and key.lower() in _CRED_KEYS and self._is_body(func.value):
                return frozenset({("src", node.lineno, f"the request body's `{key}`")})
        if isinstance(func, ast.Attribute) and func.attr in _BODY_CALLS and _is_request(func.value):
            return frozenset({("body",)})
        name = _call_name(func)
        qualified = self.module.qualified(func)
        target = self.module.local(func)
        if target is not None:
            summary = self.module.summaries.get(id(target))
            if summary is not None:
                return self._local_call(node, summary, args)
            return carried
        if _VERIFY_RE.match(name) or qualified.endswith("jwt.decode"):
            if carried:
                self._verified(node.lineno, args)
            return frozenset()
        if qualified in _SINKS or (qualified.split(".")[0] in _SINK_MODULES and name in ("connect", "create_pool")):
            self._sink(node.lineno, qualified or name, carried, node.lineno)
        if isinstance(func, ast.Attribute):
            carried = _cap(carried | self.eval(func.value))
        return carried

    def _local_call(self, node: ast.Call, summary: _Summary, args: list[frozenset]) -> frozenset:
        positional = len(node.args)
        if summary.verifies and any(args):
            self._verified(node.lineno, args)
        for index, (line, sink) in summary.sinks.items():
            if index < positional:
                self._sink(line, sink, args[index], node.lineno)
        out: set = set()
        for origin in summary.returns:
            if origin[0] == "src":
                out.add(origin)
            elif origin[0] == "param" and origin[1] < positional:
                out |= args[origin[1]]
        return _cap(frozenset(out))

    def _sink(self, line: int, name: str, carried: frozenset, call_line: int) -> None:
        if self.verified_at is not None and self.verified_at <= call_line:
            return
        for origin in sorted(carried, key=repr):
            if origin[0] == "src":
                self.hits.append(_Hit(origin, line, name, call_line, None))
            elif origin[0] == "param":
                self.sinks.setdefault(origin[1], (line, name))

    def _verified(self, line: int, parts: list[frozenset]) -> None:
        if any(origin[0] == "param" for part in parts for origin in part):
            self.verifies_param = True
        if any(origin[0] == "src" for part in parts for origin in part) and self.verified_at is None:
            self.verified_at = line


def _analyse(tree: ast.Module) -> list[_Hit]:
    module = _Module(tree)
    functions = [fn for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))]
    hits: list[_Hit] = []
    for round_ in range(_ROUNDS):
        changed = False
        hits = []
        for fn in functions:
            reader = _Function(module, fn)
            hits.extend(reader.hits)
            summary = _Summary(frozenset(reader.returns), dict(reader.sinks), reader.verifies_param)
            old = module.summaries.get(id(fn))
            if old is None or (old.returns, old.sinks, old.verifies) != (summary.returns, summary.sinks, summary.verifies):
                module.summaries[id(fn)] = summary
                changed = True
        if not changed and round_:
            break
    return hits


def _login_finding(rel: str, hits: list[_Hit]) -> tuple[Finding, int]:
    hit = min(hits, key=lambda h: (h.sink_line, h.call_line, h.source[1]))
    via = f", called from line {hit.call_line}" if hit.call_line != hit.sink_line else ""
    refused = (f"; a failed connect answers 401 at line {hit.refused_line}" if hit.refused_line
               else "; a failed connect ends the request")
    evidence = (
        f"line {hit.source[1]} reads {hit.source[2]}, and line {hit.sink_line} opens a database "
        f"connection with it (`{hit.sink_name}`{via}){refused}: the server lets the database decide who "
        "the caller is, so a pg_hba.conf line that skips the password (trust, peer, ident) lets any "
        f"password in ({_CVE}, AIDB 7.7.0 to 7.8.0)"
    )
    return make_finding(LOGIN_RULE, rel, evidence, hit.sink_line), hit.sink_line


# ---- AAK-PG-HBA-NOPASS-001 -------------------------------------------------------------------

_HBA_TYPES = frozenset({"local", "host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc"})
_INCLUDES = frozenset({"include", "include_if_exists", "include_dir"})
_NOPASS = frozenset({"trust", "peer", "ident"})
_HBA_YAML_HINT_RE = re.compile(r"pg_hba|pgHba|pg-hba")
_HOST_AUTH_RE = re.compile(r"\bPOSTGRES_HOST_AUTH_METHOD\b[\"']?[ \t]*(?:[:=][ \t]*)?[\"']?trust\b")
_YAML_HBA_LINE_RE = re.compile(r"^\s*(?:-\s+)?[\"']?((?:local|host|hostssl|hostnossl|hostgssenc|hostnogssenc)\s.*)$")
_IP_RE = re.compile(r"^[0-9a-fA-F:.]+$")


@dataclass(frozen=True)
class _HbaLine:
    line: int
    kind: str
    database: str
    user: str
    address: str
    method: str
    text: str


def _hba_tokens(line: str) -> list[str]:
    tokens: list[str] = []
    current: list[str] = []
    quoted = False
    for char in line:
        if char == '"':
            quoted = not quoted
            current.append(char)
        elif char == "#" and not quoted:
            break
        elif char.isspace() and not quoted:
            if current:
                tokens.append("".join(current))
                current = []
        else:
            current.append(char)
    if current:
        tokens.append("".join(current))
    return tokens


def _hba_entry(tokens: list[str], line: int) -> _HbaLine | None:
    kind = tokens[0].lower()
    if kind not in _HBA_TYPES:
        return None
    if kind == "local":
        if len(tokens) < 4:
            return None
        address, method = "", tokens[3]
    else:
        if len(tokens) < 5:
            return None
        address, method = tokens[3], tokens[4]
        if "/" not in address and _IP_RE.match(address) and len(tokens) >= 6 and _IP_RE.match(tokens[4]):
            address, method = f"{address}/{tokens[4]}", tokens[5]
    method = method.strip('"').lower()
    return _HbaLine(line, kind, tokens[1], tokens[2], address, method, " ".join(tokens))


def _hba_file(text: str) -> tuple[list[_HbaLine], list[int]]:
    """The lines of a pg_hba.conf (backslash continuations joined), and its include lines."""
    entries: list[_HbaLine] = []
    includes: list[int] = []
    pending: list[str] = []
    start = 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not pending:
            start = number
        if raw.rstrip().endswith("\\"):
            pending.append(raw.rstrip()[:-1])
            continue
        pending.append(raw)
        tokens = _hba_tokens(" ".join(pending))
        pending = []
        if not tokens:
            continue
        if tokens[0].lower() in _INCLUDES:
            includes.append(start)
            continue
        entry = _hba_entry(tokens, start)
        if entry is not None:
            entries.append(entry)
    return entries, includes


def _yaml_hba_lines(text: str) -> list[_HbaLine]:
    entries: list[_HbaLine] = []
    for number, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith("#"):
            continue
        match = _YAML_HBA_LINE_RE.match(raw)
        if not match:
            continue
        body = match.group(1).rstrip().rstrip(",").rstrip("\"'")
        tokens = _hba_tokens(body)
        entry = _hba_entry(tokens, number) if tokens else None
        if entry is not None:
            entries.append(entry)
    return entries


def _beyond_loopback(address: str) -> bool:
    lowered = address.lower()
    if lowered in ("localhost", "samehost"):
        return False
    if lowered in ("all", "samenet") or not _IP_RE.match(lowered.split("/")[0]):
        return True
    try:
        return not ipaddress.ip_network(lowered, strict=False).is_loopback
    except ValueError:
        return True


@dataclass
class _HbaFinding:
    rel: str
    entry: _HbaLine | None    # None for POSTGRES_HOST_AUTH_METHOD=trust
    line: int
    includes: list[int] = field(default_factory=list)


def _hba_severity(found: _HbaFinding) -> Severity:
    entry = found.entry
    if entry is None:
        return Severity.CRITICAL
    if entry.method == "trust":
        return Severity.CRITICAL if entry.kind != "local" and _beyond_loopback(entry.address) else Severity.HIGH
    return Severity.MEDIUM


def _hba_evidence(found: _HbaFinding, login: tuple[str, int] | None) -> str:
    entry = found.entry
    if entry is None:
        text = ("`POSTGRES_HOST_AUTH_METHOD` set to `trust`: the official postgres image writes "
                "`host all all all trust` into pg_hba.conf, so anyone who reaches the port connects "
                "as any role with no password")
    elif entry.method == "trust":
        where = (f"from `{entry.address}`" if entry.kind != "local" else "over the local socket")
        text = (f"line {entry.line} `{entry.text}`: `trust` admits a connection {where} as the role it "
                "names, whatever password it sends")
    else:
        text = (f"line {entry.line} `{entry.text}`: `{entry.method}` admits a connection when the "
                "client's operating system user matches the role, with no password, so a process "
                "running as the Postgres service account, as an MCP endpoint on the database host does, "
                "is that role")
    if found.includes:
        text += f" (include at line {found.includes[0]} not followed)"
    if login is not None:
        text += (f"; and {login[0]}:{login[1]} lets the database decide who an MCP caller is, so any "
                 f"password works for the roles this line admits ({_CVE} shape)")
    return text


# ---- AAK-MCP-AIDB-CVE-2026-141488-001 --------------------------------------------------------

_AIDB_INTRODUCED = (7, 7, 0)
_AIDB_FIXED = (7, 9, 0)
_AIDB_HINT_RE = re.compile(r"(?i)\baidb\b")
_CREATE_AIDB_RE = re.compile(
    r"(?is)\bCREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?\"?aidb\"?(?=[\s;'\"]|$)(?P<rest>[^;]{0,400})"
)
_ALTER_AIDB_RE = re.compile(
    r"(?is)\bALTER\s+EXTENSION\s+\"?aidb\"?\s+UPDATE\b(?:\s+TO\s+['\"]?(?P<version>\d+\.\d+(?:\.\d+)?))?"
)
_VERSION_RE = re.compile(r"(?i)\bVERSION\s+['\"]?(\d+\.\d+(?:\.\d+)?)")
_PACKAGE_RE = re.compile(
    r"\b(?P<name>edb-(?:pg|as|postgresextended-)\d+-aidb)(?:[=-](?P<version>\d+\.\d+\.\d+))?"
)
_GUC_RE = re.compile(
    r"(?i)\bedb\.endpoints_mcp_enabled\b[\"']?[ \t]*(?:(?:[=:]|TO\b)[ \t]*)?[\"']?(?P<value>on|off|true|false|yes|no|1|0)\b"
)
_MIGRATION_PART_RE = re.compile(r"(?i)migrat|alembic|flyway|liquibase|^versions$|^schema$")
_MIGRATION_SUFFIXES = frozenset({".py", ".js", ".ts", ".rb", ".go", ".java", ".kt", ".php", ".yaml", ".yml"})
_SCRIPT_SUFFIXES = frozenset({".sh", ".bash", ".yaml", ".yml"})


def _version(text: str) -> tuple[int, int, int]:
    parts = [int(p) for p in text.split(".")]
    return (parts + [0, 0])[0], (parts + [0, 0])[1], (parts + [0, 0, 0])[2]


class _Lines:
    """A file's line starts, found once, for line numbers and comment checks at match offsets."""

    _INDENT_RE = re.compile(r"[ \t]*")

    def __init__(self, text: str) -> None:
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self._commented: dict[int, bool] = {}

    def line(self, offset: int) -> int:
        return bisect.bisect_right(self.starts, offset)

    def commented(self, offset: int, marks: tuple[str, ...] = ("#",)) -> bool:
        """Whether the line holding `offset` starts (after indentation) with a comment mark."""
        number = self.line(offset)
        if number not in self._commented:
            start = self.starts[number - 1]
            indent = self._INDENT_RE.match(self.text, start)
            first = indent.end() if indent else start
            self._commented[number] = self.text.startswith(marks, first)
        return self._commented[number] and self.starts[number - 1] <= offset


def _strip_sql_comments(text: str) -> str:
    """Blank `--` line comments, keeping offsets (and so line numbers) where they were."""
    return re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), text)


def _aidb_statements(text: str) -> list[tuple[int, tuple[int, int, int] | None]]:
    """Each `CREATE EXTENSION aidb` / `ALTER EXTENSION aidb UPDATE` in order: (line, version)."""
    clean = _strip_sql_comments(text)
    lines = _Lines(clean)
    out: list[tuple[int, int, tuple[int, int, int] | None]] = []
    for match in _CREATE_AIDB_RE.finditer(clean):
        version = _VERSION_RE.search(match.group("rest"))
        out.append((match.start(), lines.line(match.start()), _version(version.group(1)) if version else None))
    for match in _ALTER_AIDB_RE.finditer(clean):
        found = match.group("version")
        out.append((match.start(), lines.line(match.start()), _version(found) if found else None))
    return [(line, version) for _, line, version in sorted(out)]


def _aidb_packages(lines: _Lines) -> list[tuple[int, tuple[int, int, int] | None, str]]:
    out = []
    for match in _PACKAGE_RE.finditer(lines.text):
        if lines.commented(match.start()):
            continue
        found = match.group("version")
        out.append((lines.line(match.start()), _version(found) if found else None, match.group("name")))
    return out


def _guc_lines(lines: _Lines) -> list[tuple[int, bool]]:
    out = []
    for match in _GUC_RE.finditer(lines.text):
        if lines.commented(match.start(), ("#", "--")):
            continue
        out.append((lines.line(match.start()), match.group("value").lower() in ("on", "true", "yes", "1")))
    return out


@dataclass
class _AidbSource:
    rel: str
    line: int
    version: tuple[int, int, int] | None
    what: str


def _aidb_finding(source: _AidbSource, guc_on: tuple[str, int] | None,
                  guc_off: tuple[str, int] | None) -> Finding | None:
    version = source.version
    if version is not None and not (_AIDB_INTRODUCED <= version < _AIDB_FIXED):
        return None
    if version is None and guc_off is not None and guc_on is None:
        return None
    shown = ".".join(str(p) for p in version) if version else None
    if guc_on is not None:
        state = f", and {guc_on[0]}:{guc_on[1]} turns that endpoint on"
    elif guc_off is not None:
        state = f"; {guc_off[0]}:{guc_off[1]} keeps that endpoint off, which EDB lists as not affected"
    else:
        state = (", when `edb.endpoints_mcp_enabled = on` (off by default; no file AAK reads sets it, and "
                 "EDB Postgres AI Agent Factory 1.0 to 1.3 ship it on)")
    if shown is not None:
        evidence = (
            f"{source.what} {shown} (line {source.line}): AIDB 7.7.0 to 7.8.0's MCP endpoint (edb-endpoints) "
            "authenticates a caller by opening a Postgres connection with the HTTP Basic credentials it "
            "sends, so a pg_hba.conf line that skips the password (peer, trust, ident) admits any password "
            f"and runs SQL as that role ({_CVE}){state}; fixed in 7.9.0"
        )
        finding = make_finding(AIDB_RULE, source.rel, evidence, source.line)
        return replace(finding, severity=Severity.MEDIUM) if guc_on is None and guc_off is not None else finding
    evidence = (
        f"{source.what} with no version AAK can read (line {source.line}): AIDB 7.7.0 to 7.8.0 carry {_CVE} "
        f"when its MCP endpoint is on{state}; confirm 7.9.0 or later, and that the endpoint is off or "
        "behind its own authentication"
    )
    return replace(make_finding(AIDB_RULE, source.rel, evidence, source.line), severity=Severity.MEDIUM)


# ---- the walk ---------------------------------------------------------------------------------


def _is_hba_file(name: str) -> bool:
    return name == "pg_hba.conf" or name.endswith(".hba") or (name.startswith("pg_hba") and name.endswith(".conf"))


def _is_migration(rel_path: Path) -> bool:
    return rel_path.suffix in _MIGRATION_SUFFIXES and any(_MIGRATION_PART_RE.search(p) for p in rel_path.parts[:-1])


def _env_like(name: str) -> bool:
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report database-login authentication, password-free pg_hba lines and AIDB's MCP endpoint.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    scanned: set[str] = set()
    logins: list[tuple[Finding, int]] = []
    hba: list[_HbaFinding] = []
    aidb: list[_AidbSource] = []
    guc_on: tuple[str, int] | None = None
    guc_off: tuple[str, int] | None = None
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            rel_path = path.relative_to(project_root)
            rel = str(rel_path)
            suffix = path.suffix.lower()
            is_py = suffix == ".py" and not TEST_FILE_RE.search(rel_path.as_posix())
            is_hba = _is_hba_file(filename)
            is_sql = suffix == ".sql" or _is_migration(rel_path)
            is_conf = suffix == ".conf" or filename == "postgresql.auto.conf"
            is_script = (suffix in _SCRIPT_SUFFIXES or filename.startswith(("Dockerfile", "Containerfile"))
                         or filename.endswith(".dockerfile") or _env_like(filename))
            if not (is_py or is_hba or is_sql or is_conf or is_script):
                continue
            try:
                text = read_text_capped(path, SOURCE_MAX_BYTES if is_py else CONFIG_MAX_BYTES, errors="replace")
            except OSError:
                continue
            read = False
            if is_py and _CONNECT_HINT_RE.search(text) and _CRED_HINT_RE.search(text):
                read = True
                try:
                    tree = parse_python(text, path)
                except (SyntaxError, ValueError):
                    tree = None
                if tree is not None:
                    hits: list[_Hit] = []
                    with refusing_overflow(path):
                        hits = walk_tree(_analyse, tree)
                    if hits:
                        logins.append(_login_finding(rel, hits))
            if is_hba:
                read = True
                entries, includes = _hba_file(text)
                hba.extend(_HbaFinding(rel, e, e.line, includes) for e in entries if e.method in _NOPASS)
            elif suffix in (".yaml", ".yml") and _HBA_YAML_HINT_RE.search(text):
                read = True
                hba.extend(_HbaFinding(rel, e, e.line) for e in _yaml_hba_lines(text) if e.method in _NOPASS)
            if (is_script or suffix in (".yaml", ".yml")) and "POSTGRES_HOST_AUTH_METHOD" in text:
                read = True
                lines = _Lines(text)
                for match in _HOST_AUTH_RE.finditer(text):
                    if not lines.commented(match.start()):
                        hba.append(_HbaFinding(rel, None, lines.line(match.start())))
            if _AIDB_HINT_RE.search(text) or "edb.endpoints_mcp_enabled" in text:
                read = True
                if is_sql:
                    statements = _aidb_statements(text)
                    if statements:
                        line, version = statements[-1]
                        aidb.append(_AidbSource(rel, line, version, "`aidb` extension"))
                lines = _Lines(text)
                if is_script or filename.startswith("Dockerfile"):
                    packages = _aidb_packages(lines)
                    if packages:
                        line, version, name = packages[-1]
                        aidb.append(_AidbSource(rel, line, version, f"`{name}`"))
                for line, on in _guc_lines(lines):
                    if on and guc_on is None:
                        guc_on = (rel, line)
                    elif not on and guc_off is None:
                        guc_off = (rel, line)
            if read:
                scanned.add(rel)
    return _findings(logins, hba, aidb, guc_on, guc_off), scanned


def _findings(logins: list[tuple[Finding, int]], hba: list[_HbaFinding], aidb: list[_AidbSource],
              guc_on: tuple[str, int] | None, guc_off: tuple[str, int] | None) -> list[Finding]:
    out: list[Finding] = []
    first_hba = min(hba, key=lambda h: (h.rel, h.line)) if hba else None
    for finding, line in logins:
        if first_hba is not None:
            finding = replace(
                finding,
                severity=Severity.CRITICAL,
                evidence=f"{finding.evidence}; and {first_hba.rel}:{first_hba.line} skips the password",
            )
        out.append(finding)
    login = (logins[0][0].file_path, logins[0][1]) if logins else None
    for found in sorted(hba, key=lambda h: (h.rel, h.line)):
        severity = Severity.CRITICAL if login is not None else _hba_severity(found)
        finding = make_finding(HBA_RULE, found.rel, _hba_evidence(found, login), found.line)
        out.append(replace(finding, severity=severity) if severity != finding.severity else finding)
    for source in sorted(aidb, key=lambda s: (s.rel, s.line)):
        aidb_finding = _aidb_finding(source, guc_on, guc_off)
        if aidb_finding is not None:
            out.append(aidb_finding)
    return out
