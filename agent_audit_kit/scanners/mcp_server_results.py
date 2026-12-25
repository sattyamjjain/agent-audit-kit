"""What an MCP server puts in its cacheable results and elicitation requests.

AAK-MCP-CACHE-SCOPE-001, AAK-MCP-ELICIT-001 and AAK-MCP-ELICIT-002, read from
Python and TypeScript/JavaScript server code. Each rule rests on the MCP
specification text of 2025-11-25 and 2026-07-28; the sections are cited in
tests/fixtures/spec_2026_results_elicitation/README.md.

* AAK-MCP-CACHE-SCOPE-001. Since 2026-07-28 the results of `server/discover`,
  `tools/list`, `prompts/list`, `resources/list`, `resources/templates/list`
  and `resources/read` carry `cacheScope`, and `"public"` lets a shared gateway
  or caching proxy serve the result to any user, even from an authenticated
  endpoint. A handler that reads who is calling (the access token, the request's
  user) and marks its own result public is reported, and so is a server-wide
  public hint (`cache_hints` / `cacheHints`) for a method whose handler in the
  same file reads the caller, or that is built inside a function reading it.
  The SDK shapes are the Python SDK's `CacheHint(scope=...)`, `cache_hints=` and
  `cache_scope=` and the TypeScript SDK's `cacheHints`, `cacheHint` and
  `cacheScope`.
* AAK-MCP-ELICIT-001. Form-mode elicitation puts what the user types through the
  client, and servers MUST NOT use it for passwords, API keys, access tokens or
  payment credentials. A form schema (the Python SDK's `ctx.elicit(message,
  schema=Model)` with a Pydantic model the file defines, `requested_schema=`,
  or a TS `requestedSchema` object literal) whose property names a secret, or
  whose field is typed `SecretStr` or has `format: "password"`, is reported.
* AAK-MCP-ELICIT-002. A URL-mode elicitation URL MUST NOT carry credentials or
  be pre-authenticated, and SHOULD be https. The URL of `ctx.elicit_url`,
  `elicit_url`, `ElicitRequestURLParams` or a TS `elicitInput({mode: "url"})` /
  `inputRequired.elicitUrl` call is read when it is a literal, an f-string or
  template, a `+` join (Python), or a name bound to one of those earlier.

Python is parsed once and walked once without recursion, with each node's
innermost enclosing function recorded on the way down. TS/JS is indexed once
by `_http_routes.CodeIndex`; each question about a range is a binary search
over positions found once per file. Test files and mock servers
(`_http_routes.TEST_FILE_RE`) are not read.
"""

from __future__ import annotations

import ast
import os
import re
from bisect import bisect_left, bisect_right
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from agent_audit_kit.models import Finding

from ._helpers import (
    SOURCE_MAX_BYTES,
    is_loopback_url,
    kept_dirs,
    make_finding,
    parse_python,
    read_text_capped,
    refusing_overflow,
    relative_posix,
    url_readings,
    walk_nodes,
)
from ._http_routes import _JS_TEMPLATE_TEXT_RE, TEST_FILE_RE, CodeIndex, find_calls
from .mcp_schema_ref_fetch import _JS_EXTS, _JS_TEST_NAME_RE

CACHE_RULE = "AAK-MCP-CACHE-SCOPE-001"
FORM_RULE = "AAK-MCP-ELICIT-001"
URL_RULE = "AAK-MCP-ELICIT-002"

#: The cacheable methods (2026-07-28 Caching, "Cacheable Results") a handler
#: answers that can depend on the caller; `server/discover` describes the server.
CACHEABLE_METHODS = ("resources/read", "resources/list", "resources/templates/list", "tools/list", "prompts/list")

# ---------------------------------------------------------------------------
# Names shared by the Python and TS/JS readers
# ---------------------------------------------------------------------------

#: The ends of a property name (lower case, `_` and `-` dropped) that ask for a
#: credential form mode must not carry: "passwords, API keys, access tokens, or
#: payment credentials" (Elicitation, User Interaction Model), plus the one-time
#: codes and card fields of the same kind.
SECRET_FIELD_ENDS = (
    "password", "passwd", "passphrase", "secret", "apikey", "token", "privatekey", "secretkey",
    "cardnumber", "creditcard", "cvv", "cvc", "ssn", "otp", "totp", "mfacode",
)
#: Query keys (lower case, `_` and `-` dropped) that make a URL carry a
#: credential or a pre-authenticated grant (Elicitation, Safe URL Handling).
CREDENTIAL_QUERY_KEYS = frozenset({
    "token", "accesstoken", "refreshtoken", "idtoken", "authtoken", "code", "authcode", "session",
    "sessionid", "sid", "sig", "signature", "key", "apikey", "password", "secret", "clientsecret", "jwt",
})
#: The ends of an interpolated name that put a credential in a URL.
CREDENTIAL_NAME_ENDS = ("token", "secret", "password", "passwd", "apikey", "signature", "credential",
                        "credentials", "jwt")

_HOLE = "\x00"  # stands for an interpolated value in a URL's literal text
_QUERY_PARAM_RE = re.compile(r"[?&]([^=&#\x00]{1,64})=")
_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")


def flat_name(name: str) -> str:
    return name.lower().replace("_", "").replace("-", "")


def secret_field(name: str) -> bool:
    return flat_name(name).endswith(SECRET_FIELD_ENDS)


def url_problems(skeleton: str, names: list[str]) -> list[str]:
    """What is wrong with an elicitation URL: its literal text, with `_HOLE` for
    each interpolated value, and the names those values read."""
    problems: list[str] = []
    scheme, sep, rest = skeleton.partition("://")
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0] if sep else ""
    if sep and scheme.strip().lower() == "http" and authority and _HOLE not in authority:
        url = skeleton.replace(_HOLE, "x")
        if any(r.scheme == "http" for r in url_readings(url)) and not is_loopback_url(url):
            problems.append(f"plain http to a remote host ({scheme.strip()}://{authority[:80]})")
    for m in _QUERY_PARAM_RE.finditer(skeleton):
        if flat_name(m.group(1)) in CREDENTIAL_QUERY_KEYS:
            problems.append(f"a `{m.group(1)}` query parameter")
    for name in names:
        if flat_name(name).endswith(CREDENTIAL_NAME_ENDS):
            problems.append(f"the value of `{name}` interpolated into it")
    return list(dict.fromkeys(problems))


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_PY_IDENTITY_CALLS = frozenset({"get_access_token", "get_current_user", "get_authenticated_user"})
_PY_IDENTITY_ATTRS = frozenset({"auth_info", "authInfo"})
_PY_REQUEST_NAMES = frozenset({"request", "req"})
_PY_REQUEST_ATTRS = frozenset({"user", "auth"})
_SCOPE_KEYWORDS = frozenset({"cache_scope", "cacheScope", "scope"})
#: Decorators (`@server.list_tools()`, `@mcp.resource("x://{id}")`) and
#: low-level `Server(on_...=handler)` arguments, by the method they answer.
_PY_DECORATOR_METHODS = {
    "resource": "resources/read", "read_resource": "resources/read", "list_resources": "resources/list",
    "list_resource_templates": "resources/templates/list", "list_tools": "tools/list",
    "list_prompts": "prompts/list",
}
_PY_HANDLER_KWARGS = {
    "on_read_resource": "resources/read", "on_list_resources": "resources/list",
    "on_list_resource_templates": "resources/templates/list", "on_list_tools": "tools/list",
    "on_list_prompts": "prompts/list",
}
_PY_ELICIT_FORM = frozenset({"elicit", "elicit_form"})
_PY_SECRET_TYPES = frozenset({"SecretStr", "SecretBytes"})


def _callee(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _string(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _keyword(call: ast.Call, *names: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg in names:
            return kw.value
    return None


def _argument(call: ast.Call, position: int, *names: str) -> ast.expr | None:
    value = _keyword(call, *names)
    if value is None and len(call.args) > position and not isinstance(call.args[position], ast.Starred):
        value = call.args[position]
    return value


@dataclass
class _PyFunction:
    """What one function (or the module, for code outside any) does."""

    name: str
    identity: tuple[str, int] | None = None  # the first read of the caller, and its line
    public_at: int | None = None  # the line of the first public scope it sets
    scoped: bool = False  # it sets a scope of its own, public or private
    methods: set[str] = field(default_factory=set)
    assigned: dict[str, ast.expr] = field(default_factory=dict)  # name -> its one assigned value


@dataclass
class _PyHint:
    method: str
    line: int
    owner: _PyFunction


class _PyFile:
    """One BFS walk of a module: every node's innermost function, and what each does."""

    def __init__(self, tree: ast.Module) -> None:
        self.module = _PyFunction("<module>")
        self.functions: dict[int, _PyFunction] = {}
        self.by_name: dict[str, _PyFunction] = {}
        self.classes: dict[str, ast.ClassDef] = {}
        self.hints: list[_PyHint] = []
        self.calls: list[tuple[ast.Call, _PyFunction]] = []
        self.dicts: list[ast.Dict] = []
        self._hint_values: set[int] = set()
        self._handler_names: list[tuple[str, str]] = []
        owner: dict[int, _PyFunction] = {id(tree): self.module}
        queue: deque[ast.AST] = deque([tree])
        while queue:
            node = queue.popleft()
            fn = owner[id(node)]
            self._visit(node, fn)
            for child in ast.iter_child_nodes(node):
                owner[id(child)] = self._function(child) if isinstance(child, _FUNCTION_NODES) else fn
                queue.append(child)
        for name, method in self._handler_names:
            if name in self.by_name:
                self.by_name[name].methods.add(method)

    def _function(self, node: ast.AST) -> _PyFunction:
        name = getattr(node, "name", "<lambda>")
        fn = self.functions[id(node)] = _PyFunction(name)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.by_name[name] = fn
            for decorator in node.decorator_list:
                method = _PY_DECORATOR_METHODS.get(_callee(decorator.func if isinstance(decorator, ast.Call) else decorator))
                if method is not None:
                    fn.methods.add(method)
        return fn

    def _visit(self, node: ast.AST, fn: _PyFunction) -> None:
        if isinstance(node, ast.Call):
            self._call(node, fn)
        elif isinstance(node, ast.Attribute):
            self._attribute(node, fn)
        elif isinstance(node, ast.Subscript):
            self._subscript(node, fn)
        elif isinstance(node, ast.Dict):
            self.dicts.append(node)
            self._dict_scope(node, fn)
        elif isinstance(node, ast.ClassDef):
            self.classes[node.name] = node
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            fn.assigned[node.targets[0].id] = node.value

    def _identity(self, fn: _PyFunction, what: str, node: ast.AST) -> None:
        if fn.identity is None:
            fn.identity = (what, getattr(node, "lineno", 0))

    def _call(self, node: ast.Call, fn: _PyFunction) -> None:
        self.calls.append((node, fn))
        name = _callee(node.func)
        if name in _PY_IDENTITY_CALLS:
            self._identity(fn, f"{name}()", node)
        if name == "get" and _headers(node.func) and _string(node.args[0] if node.args else None) is not None:
            if str(_string(node.args[0])).lower() == "authorization":
                self._identity(fn, "the Authorization header", node)
        for kw in node.keywords:
            if kw.arg == "cache_hints" and isinstance(kw.value, ast.Dict):
                self._server_hints(kw.value, fn)
            elif kw.arg in _PY_HANDLER_KWARGS and isinstance(kw.value, ast.Name):
                self._handler_names.append((kw.value.id, _PY_HANDLER_KWARGS[kw.arg]))
        if id(node) in self._hint_values:
            return
        scope = _string(_keyword(node, *(_SCOPE_KEYWORDS if name == "CacheHint" else ("cache_scope", "cacheScope"))))
        if scope is not None:
            _set_scope(fn, scope, node.lineno)

    def _attribute(self, node: ast.Attribute, fn: _PyFunction) -> None:
        if node.attr in _PY_IDENTITY_ATTRS:
            self._identity(fn, f".{node.attr}", node)
        elif node.attr in _PY_REQUEST_ATTRS and _callee(node.value) in _PY_REQUEST_NAMES:
            self._identity(fn, f"{_callee(node.value)}.{node.attr}", node)

    def _subscript(self, node: ast.Subscript, fn: _PyFunction) -> None:
        if _headers(node.value) and str(_string(node.slice)).lower() == "authorization":
            self._identity(fn, "the Authorization header", node)

    def _dict_scope(self, node: ast.Dict, fn: _PyFunction) -> None:
        if id(node) in self._hint_values:
            return
        for key, value in zip(node.keys, node.values):
            if _string(key) == "cacheScope" and _string(value) is not None:
                _set_scope(fn, str(_string(value)), node.lineno)

    def _server_hints(self, hints: ast.Dict, fn: _PyFunction) -> None:
        """`cache_hints={"resources/read": CacheHint(scope="public"), ...}`."""
        for key, value in zip(hints.keys, hints.values):
            self._hint_values.add(id(value))
            method = _string(key)
            if method not in CACHEABLE_METHODS:
                continue
            if isinstance(value, ast.Call):
                scope = _string(_keyword(value, *_SCOPE_KEYWORDS))
            elif isinstance(value, ast.Dict):
                scope = next((_string(v) for k, v in zip(value.keys, value.values)
                              if _string(k) in _SCOPE_KEYWORDS), None)
            else:
                scope = None
            if scope == "public":
                self.hints.append(_PyHint(str(method), value.lineno, fn))


def _headers(node: ast.expr) -> bool:
    """`request.headers.get(...)` / `headers[...]`: an expression ending in `headers`."""
    target = node.value if isinstance(node, ast.Attribute) and node.attr == "get" else node
    return _callee(target) == "headers"


def _set_scope(fn: _PyFunction, scope: str, line: int) -> None:
    fn.scoped = True
    if scope == "public" and fn.public_at is None:
        fn.public_at = line


def _py_cache_findings(file: _PyFile, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for fn in [file.module, *file.functions.values()]:
        if fn.public_at is not None and fn.identity is not None:
            what, line = fn.identity
            findings.append(make_finding(
                CACHE_RULE, rel,
                f"`{fn.name}` reads the caller ({what}, line {line}) and marks its result "
                "cacheScope public, so a shared cache may serve it to other users",
                fn.public_at,
            ))
    for hint in file.hints:
        reason = _hint_reason(hint.method, hint.owner, [f for f in file.functions.values() if hint.method in f.methods])
        if reason:
            findings.append(make_finding(
                CACHE_RULE, rel, f"cache_hints marks {hint.method} public, but {reason}", hint.line,
            ))
    return findings


def _hint_reason(method: str, owner: _PyFunction, handlers: list[_PyFunction]) -> str | None:
    """Why a server-wide public hint for `method` shares a per-caller result, or None."""
    if owner.identity is not None:
        what, line = owner.identity
        return (f"the server is built inside `{owner.name}`, which reads the caller ({what}, "
                f"line {line}), so what it serves can differ per caller")
    for handler in handlers:
        if handler.identity is not None and not handler.scoped:
            what, line = handler.identity
            return (f"its handler `{handler.name}` reads the caller ({what}, line {line}) "
                    "and sets no scope of its own")
    return None


def _schema_secret(node: ast.expr | None, file: _PyFile) -> tuple[str, int] | None:
    """The secret field a form schema asks for: a JSON-schema dict or a Pydantic model."""
    if isinstance(node, ast.Dict):
        return _dict_schema_secret(node)
    if isinstance(node, ast.Name) and node.id in file.classes:
        return _model_secret(file.classes[node.id])
    return None


def _dict_schema_secret(schema: ast.Dict) -> tuple[str, int] | None:
    for key, value in zip(schema.keys, schema.values):
        if _string(key) != "properties" or not isinstance(value, ast.Dict):
            continue
        for name, spec in zip(value.keys, value.values):
            field_name = _string(name)
            if field_name is not None and secret_field(field_name):
                return f"property `{field_name}`", name.lineno  # type: ignore[union-attr]
            if isinstance(spec, ast.Dict) and any(
                _string(k) == "format" and _string(v) == "password" for k, v in zip(spec.keys, spec.values)
            ):
                return f"property `{field_name}` with format password", spec.lineno
    return None


def _model_secret(model: ast.ClassDef) -> tuple[str, int] | None:
    for stmt in model.body:
        if not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name):
            continue
        name = stmt.target.id
        annotation = {_callee(n) for n in walk_nodes(stmt.annotation) if isinstance(n, (ast.Name, ast.Attribute))}
        if annotation & _PY_SECRET_TYPES:
            return f"field `{name}` typed {sorted(annotation & _PY_SECRET_TYPES)[0]}", stmt.lineno
        if secret_field(name):
            return f"field `{name}` of `{model.name}`", stmt.lineno
    return None


def _py_form_findings(file: _PyFile, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[int] = set()
    for call, _fn in file.calls:
        name = _callee(call.func)
        if name in _PY_ELICIT_FORM:
            schema = _argument(call, 1, "schema", "response_type", "requested_schema", "requestedSchema")
        else:
            schema = _keyword(call, "requested_schema", "requestedSchema")
        secret = _schema_secret(schema, file) if schema is not None else None
        if secret is not None and id(schema) not in seen:
            seen.add(id(schema))
            findings.append(_form_finding(rel, secret[0], call.lineno))
    for node in file.dicts:
        pairs = {_string(k): v for k, v in zip(node.keys, node.values)}
        schema = pairs.get("requestedSchema")
        if isinstance(schema, ast.Dict) and _string(pairs.get("mode")) != "url" and id(schema) not in seen:
            secret = _dict_schema_secret(schema)
            if secret is not None:
                seen.add(id(schema))
                findings.append(_form_finding(rel, secret[0], node.lineno))
    return findings


def _form_finding(rel: str, what: str, line: int) -> Finding:
    return make_finding(
        FORM_RULE, rel,
        f"a form-mode elicitation asks for {what}; credentials go through URL mode, never a form",
        line,
    )


def _py_url_parts(node: ast.expr | None, fn: _PyFunction, follow: bool = True) -> tuple[str, list[str]] | None:
    """The literal text of a URL expression, `_HOLE` for each interpolated value,
    and the names those values read; a name is followed to its one assignment."""
    if isinstance(node, ast.Name) and follow and node.id in fn.assigned:
        return _py_url_parts(fn.assigned[node.id], fn, follow=False)
    pieces: list[ast.expr] = []
    stack: list[ast.expr] = [node] if node is not None else []
    while stack:  # a `+` chain nests to the left: walk it without recursion
        part = stack.pop()
        if isinstance(part, ast.BinOp) and isinstance(part.op, ast.Add):
            stack.extend((part.right, part.left))
        else:
            pieces.append(part)
    if not any(isinstance(p, (ast.Constant, ast.JoinedStr)) for p in pieces):
        return None
    text: list[str] = []
    names: list[str] = []
    for piece in pieces:
        values = piece.values if isinstance(piece, ast.JoinedStr) else [piece]
        for value in values:
            if _string(value) is not None:
                text.append(str(_string(value)))
            else:
                text.append(_HOLE)
                names.extend(_callee(n) for n in walk_nodes(value) if isinstance(n, (ast.Name, ast.Attribute)))
    return "".join(text), names


def _py_url_findings(file: _PyFile, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for call, fn in file.calls:
        name = _callee(call.func)
        if name == "elicit_url":
            url = _argument(call, 1, "url")
        elif name == "ElicitRequestURLParams":
            url = _keyword(call, "url")
        else:
            continue
        findings.extend(_url_finding(rel, _py_url_parts(url, fn), call.lineno, f"{name}()"))
    for node in file.dicts:
        pairs = {_string(k): v for k, v in zip(node.keys, node.values)}
        if _string(pairs.get("mode")) == "url" and "url" in pairs:
            findings.extend(_url_finding(rel, _py_url_parts(pairs["url"], file.module, follow=False),
                                         node.lineno, "a URL-mode elicitation request"))
    return findings


def _url_finding(rel: str, parts: tuple[str, list[str]] | None, line: int, what: str) -> list[Finding]:
    if parts is None:
        return []
    problems = url_problems(*parts)
    if not problems:
        return []
    return [make_finding(URL_RULE, rel, f"{what} sends the user a URL with " + "; ".join(problems), line)]


def _python_findings(text: str, path: Path, rel: str) -> list[Finding] | None:
    try:
        tree = parse_python(text, path)
    except (SyntaxError, ValueError):
        return None
    file = _PyFile(tree)
    return [*_py_cache_findings(file, rel), *_py_form_findings(file, rel), *_py_url_findings(file, rel)]


# ---------------------------------------------------------------------------
# TS/JS
# ---------------------------------------------------------------------------

# One of these opens a span the object reader skips whole, or ends a property.
_OBJECT_PIECE_RE = re.compile(r"""[{(\[,"'`/]|(?<![\w$.])([A-Za-z_$][\w$]*)\s*:(?![:])|\.\.\.""")
_COLON_RE = re.compile(r"\s*:(?!:)")
_JS_PUBLIC_RE = re.compile(r"""(?:\bcacheScope|(['"])cacheScope\1)\s*:\s*(['"`])public\2""")
_JS_PRIVATE_RE = re.compile(r"""(?:\bcacheScope|(['"])cacheScope\1)\s*:\s*(['"`])private\2""")
_JS_IDENTITY_RE = re.compile(
    r"\bauthInfo\b|\b(?:req|request)\s*\.\s*(?:auth|user)\b|\bgetAccessToken\s*\("
    r"""|\bheaders\s*(?:\.\s*(?i:authorization)\b|\[\s*['"](?i:authorization)['"]\s*\])"""
    r"""|\bheaders\s*\.\s*get\s*\(\s*['"](?i:authorization)['"]"""
)
_JS_HANDLER_HEAD_RE = re.compile(r"(?<![\w$])()(registerResource|resource|setRequestHandler)\s*\(")
_JS_SERVER_HEAD_RE = re.compile(r"(?<![\w$.])()(McpServer|Server)\s*\(")
_JS_METHOD_HINT_RE = re.compile(
    r"""(['"`])(resources/read|resources/list|resources/templates/list|tools/list|prompts/list)\1\s*:\s*\{"""
)
_JS_REQUEST_SCHEMAS = {
    "ReadResourceRequestSchema": "resources/read", "ListResourcesRequestSchema": "resources/list",
    "ListResourceTemplatesRequestSchema": "resources/templates/list", "ListToolsRequestSchema": "tools/list",
    "ListPromptsRequestSchema": "prompts/list",
}
_JS_SCHEMA_PROPERTY_RE = re.compile(r"""(?:(?<![\w$])requestedSchema|(['"])requestedSchema\1)\s*:\s*\{""")
# A property key that ends in a secret's name, quoted or not, and `format: "password"`.
# A name starts only where no name character or `-` precedes it, so a long
# hyphenated key is read from one place, not once per hyphen.
_JS_SENSITIVE_FIELD_RE = re.compile(
    r"""(?<![\w$-])['"]?([\w$-]*?(?i:password|passwd|passphrase|secret|api[_-]?key|token|private[_-]?key"""
    r"""|secret[_-]?key|card[_-]?number|credit[_-]?card|cvv|cvc|ssn|otp|totp|mfa[_-]?code))['"]?\s*:(?!:)"""
    r"""|\bformat\s*:\s*(['"`])password\2"""
)
_JS_ELICIT_HEAD_RE = re.compile(r"(?<![\w$])()(elicitInput|elicitUrl|elicitURL)\s*\(")
_JS_BINDING_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?=[`'\"])")


class JsFile:
    """A TS/JS file indexed once, with the positions each rule asks about."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.index = CodeIndex(text)
        self._bindings: dict[str, list[int]] | None = None
        self._template_ends: dict[int, int | None] = {}

    def coded(self, pattern: re.Pattern[str]) -> list[re.Match[str]]:
        """Matches of `pattern` that start in code or at a string literal (a quoted key)."""
        index = self.index
        return [m for m in pattern.finditer(self.text) if index.in_code(m.start()) or m.start() in index._strings]

    def line(self, pos: int) -> int:
        return self.index.line_of(pos)

    def skip_masked(self, at: int) -> int:
        """The end of the string, comment or regex literal covering `at`, else `at + 1`."""
        index = self.index
        i = bisect_right(index._mask_starts, at) - 1
        if i >= 0 and at < index._mask_ends[i]:
            return index._mask_ends[i]
        return at + 1

    def opens_mask(self, at: int) -> bool:
        """Whether a string, template or comment starts at `at` (not inside one)."""
        starts = self.index._mask_starts
        i = bisect_left(starts, at)
        return i < len(starts) and starts[i] == at

    def props(self, brace: int) -> dict[str, tuple[int, int]]:
        """The top-level `key: value` properties of the object literal at `brace`,
        as name -> value span; `...` for a spread. Nested brackets are stepped
        over by their partners, so the object costs its own top-level text."""
        text, index = self.text, self.index
        close = index.close.get(brace)
        if close is None or text[brace] != "{":
            return {}
        props: dict[str, tuple[int, int]] = {}
        key: str | None = None
        start, pos, expect_key = -1, brace + 1, True
        while pos < close:
            m = _OBJECT_PIECE_RE.search(text, pos, close)
            if m is None:
                break
            at, tok = m.start(), m.group()
            if at in index._strings:
                end = index._strings[at]
                colon = _COLON_RE.match(text, end) if expect_key and tok in "\"'" else None
                if colon:
                    key, start, expect_key = text[at + 1:end - 1], colon.end(), False
                pos = colon.end() if colon else end
            elif tok == "`" and self.opens_mask(at):
                pos = _template_end(self, at) or self.skip_masked(at)
            elif not index.in_code(at) or tok == "/":
                pos = self.skip_masked(at)
            elif tok in "{([":
                pos = index.close.get(at, close - 1) + 1
            elif tok == ",":
                if key is not None:
                    props[key] = _trim(text, start, at)
                key, expect_key, pos = None, True, at + 1
            elif tok == "...":
                props["..."], pos = (at, at), at + 3
            else:
                if expect_key:
                    key, start, expect_key = m.group(1), m.end(), False
                pos = m.end()
        if key is not None:
            props[key] = _trim(text, start, close)
        return props

    def string_parts(self, start: int, end: int) -> tuple[str, list[str]] | None:
        """A string or template literal spanning exactly `start:end`: its text with
        `_HOLE` for each `${...}`, and the names those read."""
        text, index = self.text, self.index
        if start >= end or text[start] not in "\"'`":
            return None
        if text[start] != "`" or index._strings.get(start) == end:
            return (text[start + 1:end - 1], []) if index._strings.get(start) == end else None
        parts: list[str] = []
        names: list[str] = []
        pos = start + 1
        while pos < end:
            stop = _JS_TEMPLATE_TEXT_RE.match(text, pos).end()  # type: ignore[union-attr]
            parts.append(text[pos:stop])
            if text.startswith("`", stop):
                return (_HOLE.join(parts), names) if stop + 1 == end else None
            close = index.close.get(stop + 1) if text.startswith("${", stop) else None
            if close is None:
                return None
            names.extend(_IDENT_RE.findall(text, stop + 2, close))
            pos = close + 1
        return None

    def bound_string(self, name: str, before: int) -> tuple[int, int] | None:
        """The string or template literal the nearest `const|let|var name = ...`
        before `before` binds, as a span."""
        if self._bindings is None:
            self._bindings = {}
            for m in self.coded(_JS_BINDING_RE):
                self._bindings.setdefault(m.group(1), []).append(m.end())
        starts = self._bindings.get(name, [])
        i = bisect_left(starts, before) - 1
        if i < 0:
            return None
        start = starts[i]
        end = self.index._strings.get(start)
        if end is None and self.text[start] == "`":
            end = _template_end(self, start)
        return (start, end) if end is not None else None


def _template_end(js: JsFile, start: int) -> int | None:
    """Where the template literal opening at `start` ends, read once per template."""
    if start not in js._template_ends:
        js._template_ends[start] = _read_template_end(js, start)
    return js._template_ends[start]


def _read_template_end(js: JsFile, start: int) -> int | None:
    text, index = js.text, js.index
    pos = start + 1
    while pos < len(text):
        stop = _JS_TEMPLATE_TEXT_RE.match(text, pos).end()  # type: ignore[union-attr]
        if text.startswith("`", stop):
            return stop + 1
        close = index.close.get(stop + 1) if text.startswith("${", stop) else None
        if close is None:
            return None
        pos = close + 1
    return None


def _trim(text: str, start: int, end: int) -> tuple[int, int]:
    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    return start, end


class Positions:
    """Sorted match positions of one file, to ask for the first inside a range."""

    def __init__(self, matches: list[re.Match[str]]) -> None:
        self.matches = sorted(matches, key=lambda m: m.start())
        self.starts = [m.start() for m in self.matches]

    def first(self, start: int, end: int) -> re.Match[str] | None:
        i = bisect_left(self.starts, start)
        return self.matches[i] if i < len(self.starts) and self.starts[i] < end else None


@dataclass
class _JsHandler:
    method: str
    start: int  # the handler argument's span
    end: int
    call_start: int
    call_end: int


def _js_handlers(js: JsFile) -> list[_JsHandler]:
    handlers: list[_JsHandler] = []
    text = js.text
    for call in find_calls(js.index, _JS_HANDLER_HEAD_RE):
        args = [span for span in call.args if span[0] < span[1]]  # a trailing comma leaves an empty one
        if not args:
            continue
        if call.method == "setRequestHandler":
            first = text[args[0][0]:args[0][1]]
            method = _JS_REQUEST_SCHEMAS.get(first) or js.index.string_literal(*args[0])
            if method not in CACHEABLE_METHODS:
                continue
        elif call.method == "resource" and not _after_dot(text, call.start):
            continue
        else:
            method = "resources/read"
        start, end = args[-1]
        handlers.append(_JsHandler(str(method), start, end, call.paren, js.index.close[call.paren]))
    return handlers


def _after_dot(text: str, at: int) -> bool:
    """Whether the name at `at` is a property (`server.resource`), read back past blanks."""
    q = at - 1
    while q >= 0 and at - q <= 256 and text[q].isspace():
        q -= 1
    return q >= 0 and text[q] == "."


def _js_cache_findings(js: JsFile, rel: str) -> list[Finding]:
    public, private, identity = (Positions(js.coded(p)) for p in (_JS_PUBLIC_RE, _JS_PRIVATE_RE, _JS_IDENTITY_RE))
    findings: list[Finding] = []
    handlers = _js_handlers(js)
    for h in handlers:
        mark, who = public.first(h.call_start, h.call_end), identity.first(h.start, h.end)
        if mark is not None and who is not None and private.first(h.call_start, h.call_end) is None:
            findings.append(make_finding(
                CACHE_RULE, rel,
                f"the {h.method} handler reads the caller (`{who.group()}`, line {js.line(who.start())}) "
                "and marks its result cacheScope public, so a shared cache may serve it to other users",
                js.line(mark.start()),
            ))
    hints = [m for m in js.coded(_JS_METHOD_HINT_RE)
             if public.first(m.end() - 1, js.index.close.get(m.end() - 1, m.end())) is not None]
    servers = sorted(call.paren for call in find_calls(js.index, _JS_SERVER_HEAD_RE)) if hints else []
    per_method: dict[str, str] = {}
    for h in handlers:
        who = identity.first(h.start, h.end)
        own = public.first(h.call_start, h.call_end) or private.first(h.call_start, h.call_end)
        if who is not None and own is None:
            per_method.setdefault(h.method, (
                f"its handler at line {js.line(h.call_start)} reads the caller (`{who.group()}`, "
                f"line {js.line(who.start())}) and sets no scope of its own"))
    for m in hints:
        reason = _js_server_reason(js, m.start(), servers, identity) or per_method.get(m.group(2))
        if reason:
            findings.append(make_finding(CACHE_RULE, rel, f"cacheHints marks {m.group(2)} public, but {reason}",
                                         js.line(m.start())))
    return findings


def _js_server_reason(js: JsFile, at: int, servers: list[int], identity: Positions) -> str | None:
    """Why the `McpServer(...)` call holding the hint at `at` serves per caller: the
    block it is built in (the latest call opened before the hint) reads the caller."""
    index = js.index
    i = bisect_left(servers, at) - 1
    if i < 0 or index.close.get(servers[i], -1) < at:
        return None
    block = index.block_of.get(servers[i], -1)
    who = identity.first(block, index.close.get(block, block)) if block >= 0 else None
    if who is None:
        return None
    return (f"the server is built in a function that reads the caller (`{who.group()}`, "
            f"line {js.line(who.start())}), so what it serves can differ per caller")


def _js_form_findings(js: JsFile, rel: str) -> list[Finding]:
    secrets = Positions(js.coded(_JS_SENSITIVE_FIELD_RE))
    findings: list[Finding] = []
    reported: set[int] = set()
    for m in js.coded(_JS_SCHEMA_PROPERTY_RE):
        brace = m.end() - 1
        hit = secrets.first(brace, js.index.close.get(brace, brace))
        if hit is not None and hit.start() not in reported:
            reported.add(hit.start())
            what = f"property `{hit.group(1)}`" if hit.group(1) else "a property with format password"
            findings.append(_form_finding(rel, what, js.line(hit.start())))
    return findings


def _js_url_findings(js: JsFile, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    text = js.text
    for call in find_calls(js.index, _JS_ELICIT_HEAD_RE):
        if not call.args or text[call.args[0][0]:call.args[0][0] + 1] != "{":
            continue
        props = js.props(call.args[0][0])
        if call.method == "elicitInput" and js.index.string_literal(*props.get("mode", (0, 0))) != "url":
            continue
        if "url" not in props:
            continue
        start, end = props["url"]
        if _IDENT_RE.fullmatch(text, start, end):
            span = js.bound_string(text[start:end], start)
            if span is None:
                continue
            start, end = span
        findings.extend(_url_finding(rel, js.string_parts(start, end), js.line(call.start), f"{call.method}()"))
    return findings


def _js_findings(text: str, rel: str) -> list[Finding]:
    if not any(word in text for word in ("cacheScope", "requestedSchema", "elicitInput", "elicitUrl", "elicitURL")):
        return []
    js = JsFile(text)
    found: list[Finding] = []
    if "cacheScope" in text:
        found.extend(_js_cache_findings(js, rel))
    if "requestedSchema" in text:
        found.extend(_js_form_findings(js, rel))
    found.extend(_js_url_findings(js, rel))
    return found


_PY_HINT_RE = re.compile(r"cache_scope|cacheScope|CacheHint|cache_hints|elicit|requestedSchema|requested_schema"
                         r"|ElicitRequestURLParams")


def source_files(project_root: Path, vue: bool = False) -> list[tuple[Path, str, bool]]:
    """Every Python and TS/JS source (and Vue component, with `vue`) below
    `project_root` that is not a test, a mock, a declaration file or in a skipped
    directory: (path, relative path, is not Python)."""
    out: list[tuple[Path, str, bool]] = []
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for filename in sorted(filenames):
            js = filename.endswith(_JS_EXTS) or (vue and filename.endswith(".vue"))
            if not js and not filename.endswith(".py"):
                continue
            path = Path(dirpath) / filename
            rel = relative_posix(path, project_root)
            if TEST_FILE_RE.search(rel) or (js and _JS_TEST_NAME_RE.search(filename)):
                continue
            out.append((path, rel, js))
    return out


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report MCP server code that marks a per-caller result publicly cacheable, asks
    for a credential through a form-mode elicitation, or sends a URL-mode
    elicitation URL that carries a credential or uses plain http.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path, rel, js in source_files(project_root):
        try:
            text = read_text_capped(path, SOURCE_MAX_BYTES, errors="replace")
        except OSError:
            continue
        found: list[Finding] = []
        if js:
            found = _js_findings(text, rel)
        elif _PY_HINT_RE.search(text):
            with refusing_overflow(path):
                found = _python_findings(text, path, rel) or []
        else:
            continue
        scanned.add(rel)
        findings.extend(sorted(found, key=lambda f: (f.line_number or 0, f.rule_id, f.evidence)))
    return findings, scanned
