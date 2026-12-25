"""MCP authorization features of 2025-11-25 and 2026-07-28: client ID metadata
documents and enterprise-managed authorization.

AAK-OAUTH-CIMD-001/002/003 and AAK-MCP-EMA-001/002, read from Python and
TypeScript/JavaScript code and from committed JSON documents. Each rule rests on
the specification text cited in tests/fixtures/mcp_spec_2026/README.md.

* AAK-OAUTH-CIMD-001. An authorization server that supports Client ID Metadata
  Documents fetches the URL a client sends as its `client_id`, and the
  specification tells it to consider server-side request forgery (Authorization
  Security Considerations, "Authorization Server Abuse Protection"). A fetch of
  the request's `client_id` with no private-address or allow-list check before
  it, in the same function, is reported.
* AAK-OAUTH-CIMD-002. After the fetch the server MUST check that the document's
  `client_id` matches the URL exactly and MUST check the authorization request's
  redirect URI against the document's `redirect_uris` (Client Registration,
  "Implementation Requirements"). A function that fetches the document and uses
  it without the first comparison, or that reads the request's `redirect_uri`
  without a membership test against `redirect_uris`, is reported.
* AAK-OAUTH-CIMD-003. A committed metadata document (JSON with `client_id`,
  `client_name` and `redirect_uris`) whose `client_id` is not an https URL with a
  path, or that lists a redirect URI over plain http to a remote host or with a
  wildcard, is reported: every redirect URI must be `localhost` or https
  (Communication Security) and the `client_id` must use https and have a path.
* AAK-MCP-EMA-001. An MCP authorization server exchanges an ID-JAG through the
  jwt-bearer grant and must validate its signature, audience, issuer and expiry
  (the Enterprise-Managed Authorization extension, "For MCP Authorization
  Servers"). In a file naming both the jwt-bearer grant and the ID-JAG type, a
  decode with signature or audience checks off is reported: PyJWT and python-jose
  options that turn `verify_signature` or `verify_aud` off, `verify=False`, an
  `algorithms` list holding `none`, python-jose's unverified claims, and in
  TS/JS `jsonwebtoken`'s `decode` or jose's `decodeJwt` with no verify call in
  the file, and a `verify` or `jwtVerify` whose options name no `audience`.
* AAK-MCP-EMA-002. The client asks its identity provider for the ID-JAG with a
  token exchange whose `audience` is the MCP authorization server's issuer. A
  request body naming the ID-JAG token type with no `audience` is reported.

Python is parsed once and walked once breadth first, grouping each node under
its innermost function; whether an expression reads a value is decided once per
node. TS/JS is indexed once by `_http_routes.CodeIndex` (through
`mcp_server_results.JsFile`), and each per-call question is a binary search
over positions found once per file, inside a fixed window. Test files and mocks
(`_http_routes.TEST_FILE_RE`) are not read.
"""

from __future__ import annotations

import ast
import os
import re
from bisect import bisect_left
from collections import deque
from pathlib import Path
from typing import Callable, Iterator

from agent_audit_kit.models import Finding

from ._helpers import (
    CONFIG_MAX_BYTES,
    SOURCE_MAX_BYTES,
    find_line_number,
    is_loopback_url,
    kept_dirs,
    loads_json,
    make_finding,
    parse_python,
    read_text_capped,
    refusing_overflow,
    relative_posix,
    walk_nodes,
)
from ._http_routes import TEST_FILE_RE
from .mcp_schema_ref_fetch import _JS_EXTS, _JS_TEST_NAME_RE
from .mcp_server_results import JsFile, Positions, _argument, _callee, _keyword, _string

CIMD_FETCH_RULE = "AAK-OAUTH-CIMD-001"
CIMD_CHECKS_RULE = "AAK-OAUTH-CIMD-002"
CIMD_DOCUMENT_RULE = "AAK-OAUTH-CIMD-003"
EMA_VERIFY_RULE = "AAK-MCP-EMA-001"
EMA_AUDIENCE_RULE = "AAK-MCP-EMA-002"

#: How far back from a TS/JS fetch a private-address or allow-list check is looked for.
JS_GUARD_WINDOW = 2_000
#: How far after a TS/JS fetch the document checks are looked for, and how far
#: either side of it the request's `redirect_uri` is.
JS_CHECK_WINDOW = 3_000
#: The longest right-hand side of a TS/JS `const`, `let` or `var` that is read.
JS_BINDING_WINDOW = 300

# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------


def project_files(project_root: Path, other: Callable[[str], bool] | None = None) -> Iterator[tuple[Path, str, str]]:
    """Every Python and TS/JS source below `project_root`, and every other file
    `other` accepts by name, that is not a test, a mock, a declaration file or in a
    skipped directory: (path, relative path, "py" | "js" | "other")."""
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for filename in sorted(filenames):
            if filename.endswith(".py"):
                kind = "py"
            elif filename.endswith(_JS_EXTS):
                kind = "js"
            elif other is not None and other(filename):
                kind = "other"
            else:
                continue
            path = Path(dirpath) / filename
            rel = relative_posix(path, project_root)
            if TEST_FILE_RE.search(rel) or (kind == "js" and _JS_TEST_NAME_RE.search(filename)):
                continue
            yield path, rel, kind


def read_source(path: Path, kind: str) -> str | None:
    try:
        return read_text_capped(path, SOURCE_MAX_BYTES if kind != "other" else CONFIG_MAX_BYTES, errors="replace")
    except OSError:
        return None


# ---------------------------------------------------------------------------
# Python: scopes, positions, and reads decided once per node
# ---------------------------------------------------------------------------

_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def py_scopes(tree: ast.Module) -> list[tuple[ast.AST, list[ast.AST]]]:
    """The module and each function, with the nodes inside it but not inside a
    function nested in it, from one breadth-first walk."""
    groups: dict[int, list[ast.AST]] = {id(tree): []}
    scopes: list[ast.AST] = [tree]
    owner: dict[int, int] = {id(tree): id(tree)}
    queue: deque[ast.AST] = deque([tree])
    while queue:
        node = queue.popleft()
        mine = owner[id(node)]
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _FUNCTION_NODES):
                owner[id(child)] = id(child)
                groups[id(child)] = []
                scopes.append(child)
            else:
                owner[id(child)] = mine
                groups[mine].append(child)
            queue.append(child)
    return [(scope, groups[id(scope)]) for scope in scopes]


def position(node: ast.AST) -> tuple[int, int]:
    return getattr(node, "lineno", 0), getattr(node, "col_offset", 0)


def placed_nodes(nodes: list[ast.AST]) -> list[ast.AST]:
    """The nodes that carry a position, in source order."""
    return sorted((n for n in nodes if hasattr(n, "lineno")), key=position)


def parameters(scope: ast.AST) -> list[str]:
    args = getattr(scope, "args", None)
    if not isinstance(args, ast.arguments):
        return []
    every = [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]
    return [a.arg for a in every if a is not None]


def target_names(node: ast.AST) -> list[str]:
    """The plain names an assignment binds."""
    if isinstance(node, ast.Assign):
        targets = list(node.targets)
    elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
        targets = [node.target]
    else:
        return []
    out: list[str] = []
    for t in targets:
        for n in walk_nodes(t) if isinstance(t, (ast.Tuple, ast.List)) else [t]:
            if isinstance(n, ast.Name):
                out.append(n.id)
    return out


def assigned_value(node: ast.AST) -> ast.expr | None:
    if isinstance(node, (ast.Assign, ast.NamedExpr)):
        return node.value
    if isinstance(node, ast.AnnAssign):
        return node.value
    return None


class Reads:
    """Whether an expression holds a node `leaf` accepts, decided once per node.

    Children are decided before their parent in one explicit walk that stops at
    nodes already decided, so nested expressions cost their own size once. The
    leaf test may depend on what the caller has learned so far (names bound
    earlier in the function); each node is decided when its statement is reached.
    """

    def __init__(self, leaf: Callable[[ast.AST], bool]) -> None:
        self.leaf = leaf
        self.memo: dict[int, bool] = {}

    def __call__(self, expr: ast.AST | None) -> bool:
        if expr is None:
            return False
        memo = self.memo
        known = memo.get(id(expr))
        if known is not None:
            return known
        order: list[ast.AST] = []
        stack: list[ast.AST] = [expr]
        while stack:
            node = stack.pop()
            if id(node) in memo:
                continue
            order.append(node)
            stack.extend(ast.iter_child_nodes(node))
        for node in reversed(order):
            memo[id(node)] = self.leaf(node) or any(memo.get(id(c), False) for c in ast.iter_child_nodes(node))
        return memo[id(expr)]


def key_read(node: ast.AST, key: str) -> ast.expr | None:
    """The object `node` reads `key` from (`x["key"]`, `x.key`, `x.get("key")`), or None."""
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load) and _string(node.slice) == key:
        return node.value
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load) and node.attr == key:
        return node.value
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "getlist")
            and node.args and _string(node.args[0]) == key):
        return node.func.value
    return None


_PY_HTTP_RECEIVER_RE = re.compile(r"(?i)^(?:requests|httpx|aiohttp|urllib3|niquests)$|client|session|http")
_PY_FETCH_METHODS = frozenset({"get", "post", "head", "put", "request", "stream"})


def call_name(call: ast.Call) -> str:
    """`receiver.method` or `name`, for evidence."""
    func = call.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, (ast.Name, ast.Attribute)):
        return f"{_callee(func.value)}.{func.attr}"
    return _callee(func)


def py_fetch_url(call: ast.Call) -> ast.expr | None:
    """The URL argument of an outbound HTTP call, or None for any other call."""
    name = _callee(call.func)
    if name in ("urlopen", "urlretrieve"):
        return _argument(call, 0, "url")
    if name not in _PY_FETCH_METHODS or not isinstance(call.func, ast.Attribute):
        return None
    if not _PY_HTTP_RECEIVER_RE.search(_callee(call.func.value)):
        return None
    return _argument(call, 1 if name in ("request", "stream") else 0, "url")


# ---------------------------------------------------------------------------
# AAK-OAUTH-CIMD-001 / -002, Python
# ---------------------------------------------------------------------------

#: A file that may hold authorization-server code: it names CIMD support, the
#: authorization flow, or a token route.
_AS_FILE_RE = re.compile(r"client_id_metadata_document_supported|(?i:authoriz)|[/]token\b")
#: A call that checks where a URL points, whatever it decides.
GUARD_NAME_RE = re.compile(
    r"(?i)safe(?!parse)|allow|trust|ssrf|private|permit|whitelist|blocklist|denylist"
    r"|(?:validate|verify|check|ensure|assert|guard)_?\w*(?:url|uri|host|address|domain|target)"
)
_IP_PROPERTIES = frozenset({"is_private", "is_loopback", "is_link_local", "is_reserved", "is_global",
                            "is_multicast", "is_unspecified"})
_ALLOW_LIST_RE = re.compile(r"(?i)allow|trust|permit|whitelist|known|registered|approved")
_EQUALITY = (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)


def _named(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


_URL_WRAPPERS = frozenset({"str", "URL", "urlparse", "urlsplit", "AnyHttpUrl", "HttpUrl", "unquote"})
_URL_METHODS = frozenset({"strip", "rstrip", "lstrip", "lower", "geturl", "format"})
#: How many wrappers (`str(...)`, `.strip()`, a join's left side) are unwrapped.
_UNWRAP = 32


def leading(expr: ast.AST | None) -> ast.AST | None:
    """The part a URL expression starts with, the one that holds its scheme and host:
    the left side of a `+` or `%` join, an f-string's first piece, the argument of
    `str(...)` or `urlparse(...)`, the receiver of `.strip()` or `.format()`. A
    value read further in lands in the path or the query."""
    node = expr
    for _ in range(_UNWRAP):
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            node = node.left
        elif isinstance(node, ast.JoinedStr):
            if not node.values:
                return None
            first = node.values[0]
            node = first.value if isinstance(first, ast.FormattedValue) else first
        elif isinstance(node, ast.Await):
            node = node.value
        elif isinstance(node, ast.Call) and _callee(node.func) in _URL_WRAPPERS and node.args:
            node = node.args[0]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _URL_METHODS:
            node = node.func.value
        else:
            break
    return node


def _py_guard(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        return bool(GUARD_NAME_RE.search(_callee(node.func)))
    if isinstance(node, ast.Attribute):
        return node.attr in _IP_PROPERTIES
    if isinstance(node, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops):
        return any(_ALLOW_LIST_RE.search(_named(c)) for c in node.comparators)
    return False


def _py_cimd_scope(scope: ast.AST, nodes: list[ast.AST], rel: str) -> list[Finding]:
    tainted = {p for p in parameters(scope) if p in ("client_id", "clientId")}
    documents: set[str] = set()
    cid = Reads(lambda n: (isinstance(n, ast.Name) and n.id in tainted) or key_read(n, "client_id") is not None)

    def client_id_url(url: ast.expr | None) -> bool:
        return url is not None and cid(leading(url))

    fetched = Reads(lambda n: isinstance(n, ast.Call) and client_id_url(py_fetch_url(n)))
    doc = Reads(lambda n: isinstance(n, ast.Name) and n.id in documents)
    fetches: list[ast.Call] = []
    first_guard: tuple[int, int] | None = None
    ordered = placed_nodes(nodes)
    for node in ordered:
        value = assigned_value(node)
        if value is not None:
            names = target_names(node)
            if fetched(value) or doc(value):
                documents.update(names)
            elif cid(leading(value)):
                tainted.update(names)
        if isinstance(node, ast.Call) and client_id_url(py_fetch_url(node)):
            fetches.append(node)
        if first_guard is None and _py_guard(node):
            first_guard = position(node)
    if not fetches:
        return []
    findings: list[Finding] = []
    for call in fetches:
        if first_guard is None or first_guard >= position(call):
            findings.append(_fetch_finding(rel, call_name(call), call.lineno))
    missing = _py_missing_checks(scope, ordered, doc) if documents else []
    if missing:
        findings.append(_checks_finding(rel, missing, fetches[0].lineno))
    return findings


def _py_missing_checks(scope: ast.AST, ordered: list[ast.AST], doc: Reads) -> list[str]:
    """What the function that fetched the document leaves out, or nothing when it
    hands the document back to its caller."""
    if any(isinstance(n, ast.Return) and _hands_back(n.value, doc) for n in ordered):
        return []
    redirect_list = Reads(lambda n: key_read(n, "redirect_uris") is not None)
    compared = reads_redirect = checks_redirect = False
    reads_redirect = "redirect_uri" in parameters(scope)
    for n in ordered:
        if isinstance(n, ast.Compare):
            operands = [n.left, *n.comparators]
            if any(isinstance(op, _EQUALITY) for op in n.ops) and any(
                    (base := key_read(o, "client_id")) is not None and doc(base) for o in operands):
                compared = True
            if any(isinstance(op, (ast.In, ast.NotIn)) for op in n.ops) and any(redirect_list(c) for c in n.comparators):
                checks_redirect = True
        elif (isinstance(n, ast.Name) and n.id == "redirect_uri") or key_read(n, "redirect_uri") is not None:
            reads_redirect = True
    missing: list[str] = []
    if not compared:
        missing.append("compares the document's client_id with the URL it was fetched from")
    if reads_redirect and not checks_redirect:
        missing.append("checks the request's redirect_uri against the document's redirect_uris")
    return missing


def _hands_back(value: ast.expr | None, doc: Reads) -> bool:
    """Whether a return gives the document itself to the caller: the name it is bound
    to, awaited, parsed (`return response.json()`) or passed whole to a call
    (`return Metadata(**doc)`)."""
    while isinstance(value, ast.Await):
        value = value.value
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and isinstance(value.func.value, ast.Name):
        if doc(value.func.value):
            return True
    if isinstance(value, ast.Call):
        args = [a.value if isinstance(a, ast.Starred) else a for a in value.args]
        args += [kw.value for kw in value.keywords]
        return any(isinstance(a, ast.Name) and doc(a) for a in args)
    return isinstance(value, ast.Name) and doc(value)


def _fetch_finding(rel: str, name: str, line: int) -> Finding:
    return make_finding(
        CIMD_FETCH_RULE, rel,
        f"authorization-server code fetches the client_id URL from the request ({name}) with no "
        "private-address or allow-list check before it, so any client can make the server request "
        "internal or metadata addresses",
        line,
    )


def _checks_finding(rel: str, missing: list[str], line: int) -> Finding:
    return make_finding(
        CIMD_CHECKS_RULE, rel,
        "the function that fetches the client metadata document uses it, but never "
        + " and never ".join(missing),
        line,
    )


# ---------------------------------------------------------------------------
# AAK-MCP-EMA-001 / -002, Python
# ---------------------------------------------------------------------------

_JWT_BEARER = "jwt-bearer"
_ID_JAG_RE = re.compile(r"(?i)id[-_]?jag")
_JWT_RECEIVERS = frozenset({"jwt", "jose", "jws", "pyjwt", "PyJWT"})
_VERIFY_OPTIONS = ("verify_signature", "verify_aud")


def _py_jwt_call(call: ast.Call) -> str:
    """The method of a PyJWT or python-jose call (`jwt.decode`), or ""."""
    if not isinstance(call.func, ast.Attribute):
        return ""
    receiver = call.func.value
    name = receiver.id if isinstance(receiver, ast.Name) else receiver.attr if isinstance(receiver, ast.Attribute) else ""
    return call.func.attr if name in _JWT_RECEIVERS else ""


def _py_unverified(call: ast.Call) -> str | None:
    """What a JWT decode turns off, or None."""
    method = _py_jwt_call(call)
    if method == "get_unverified_claims":
        return "reads the claims with get_unverified_claims, which checks no signature"
    if method not in ("decode", "decode_complete"):
        return None
    options = _keyword(call, "options")
    if isinstance(options, ast.Dict):
        for key, value in zip(options.keys, options.values):
            if _string(key) in _VERIFY_OPTIONS and isinstance(value, ast.Constant) and value.value is False:
                return f"decodes it with {_string(key)} off"
    verify = _keyword(call, "verify")
    if isinstance(verify, ast.Constant) and verify.value is False:
        return "decodes it with verify=False"
    algorithms = _keyword(call, "algorithms")
    if isinstance(algorithms, (ast.List, ast.Tuple, ast.Set)) and any(
            str(_string(e) or "").lower() == "none" for e in algorithms.elts):
        return "decodes it accepting the `none` algorithm, an unsigned token"
    return None


def _id_jag_value(node: ast.AST | None) -> bool:
    value = _string(node)
    if value is not None:
        return bool(_ID_JAG_RE.search(value))
    return bool(_ID_JAG_RE.search(_named(node))) if node is not None else False


def _py_token_exchange(node: ast.AST, scope_keys: set[str]) -> bool:
    """A request body that names the ID-JAG token type with no `audience`: a dict
    literal, a `dict(...)` call, or an item assignment when the function sets no
    `audience` anywhere."""
    if isinstance(node, ast.Dict):
        keys = [_string(k) if k is not None else None for k in node.keys]
        if None in keys or "requested_token_type" not in keys:
            return False
        value = node.values[keys.index("requested_token_type")]
        return _id_jag_value(value) and "audience" not in keys
    if isinstance(node, ast.Call) and _callee(node.func) == "dict":
        names = [kw.arg for kw in node.keywords]
        if None in names or "requested_token_type" not in names or node.args:
            return False
        return _id_jag_value(_keyword(node, "requested_token_type")) and "audience" not in names
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target = node.targets[0]
        if isinstance(target, ast.Subscript) and _string(target.slice) == "requested_token_type":
            return _id_jag_value(node.value) and "audience" not in scope_keys
    return False


def _py_ema_scope(nodes: list[ast.AST], rel: str, verifies: bool) -> list[Finding]:
    keys = {s for n in nodes for s in [_string(n)] if s is not None}
    keys |= {n.arg for n in nodes if isinstance(n, ast.keyword) and n.arg}
    findings: list[Finding] = []
    for node in nodes:
        if verifies and isinstance(node, ast.Call):
            what = _py_unverified(node)
            if what:
                findings.append(_verify_finding(rel, what, node.lineno))
        if _py_token_exchange(node, keys):
            findings.append(_audience_finding(rel, getattr(node, "lineno", 0)))
    return findings


def _verify_finding(rel: str, what: str, line: int) -> Finding:
    return make_finding(
        EMA_VERIFY_RULE, rel,
        f"code that accepts ID-JAG assertions through the jwt-bearer grant {what}, so an assertion "
        "the enterprise identity provider never signed, or one minted for another authorization "
        "server, is accepted",
        line,
    )


def _audience_finding(rel: str, line: int) -> Finding:
    return make_finding(
        EMA_AUDIENCE_RULE, rel,
        "a token-exchange request for an ID-JAG names no audience, so the identity provider is not "
        "told which MCP authorization server the grant is for",
        line,
    )


def _python_findings(text: str, path: Path, rel: str) -> list[Finding] | None:
    cimd = "client_id" in text and _AS_FILE_RE.search(text) is not None
    verifies = _JWT_BEARER in text and _ID_JAG_RE.search(text) is not None
    exchange = "requested_token_type" in text
    if not (cimd or verifies or exchange):
        return None
    try:
        tree = parse_python(text, path)
    except (SyntaxError, ValueError):
        return []
    findings: list[Finding] = []
    for scope, nodes in py_scopes(tree):
        if cimd:
            findings.extend(_py_cimd_scope(scope, nodes, rel))
        if verifies or exchange:
            findings.extend(_py_ema_scope(nodes, rel, verifies))
    return findings


# ---------------------------------------------------------------------------
# TS/JS
# ---------------------------------------------------------------------------

JS_IDENT_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)(?![\w$])")
JS_BINDING_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{1,80})?=(?![=>])")
JS_DESTRUCTURE_RE = re.compile(r"\b(?:const|let|var)\s*\{([^{}]{0,300})\}\s*(?::[^=;\n]{1,80})?=(?![=>])")
_STATEMENT_END_RE = re.compile(r"[;\n]")
_JS_FETCH_RE = re.compile(
    r"(?<![\w$.])(fetch|axios|got|ky|request)\s*\("
    r"|(?<![\w$])((?:axios|got|ky|https?|undici)\s*\.\s*(?:get|post|head|request|stream))\s*\("
)
_JS_CLIENT_ID_RE = re.compile(r"\bclient_id\b")
_JS_WRAPPER_RE = re.compile(r"\s*(?:await\s+)?(?:String|new\s+URL|encodeURI|decodeURIComponent|decodeURI)\s*\(")
_JS_OPERAND_RE = re.compile(r"(?:await\s+)?(?:[A-Za-z_$][\w$]*(?![\w$])|\?\.|\.|\[[^\]\n]{0,80}\])+")


def js_leading(js: JsFile, start: int, end: int) -> tuple[int, int] | None:
    """The span a TS/JS URL value starts with, the one that holds its scheme and
    host: the first operand, the argument of `String(...)` or `new URL(...)`, a
    template literal's first `${...}`. None when it starts with literal text."""
    text = js.text
    for _ in range(8):
        wrapper = _JS_WRAPPER_RE.match(text, start, end)
        if wrapper is None:
            break
        start = wrapper.end()
    while start < end and text[start].isspace():
        start += 1
    if start >= end or text[start] in "'\"":
        return None
    if text[start] == "`":
        close = js.index.close.get(start + 2) if text.startswith("${", start + 1) else None
        return (start + 3, close) if close is not None and close <= end else None
    operand = _JS_OPERAND_RE.match(text, start, end)
    return (start, operand.end()) if operand else None
_JS_GUARD_RE = re.compile(
    r"(?<![\w$])([A-Za-z_$][\w$]*)\s*\("
    r"|(?<![\w$])([A-Za-z_$][\w$]*)\s*\.\s*(?:includes|has|indexOf|some)\s*\("
)
_JS_CID_COMPARE_RE = re.compile(
    r"""(?:\.client_id\b|\[\s*['"]client_id['"]\s*\])\s*(?:===?|!==?)"""
    r"""|(?:===?|!==?)\s*[\w$.?]*(?:\.client_id\b|\[\s*['"]client_id['"]\s*\])"""
)
_JS_REDIRECT_READ_RE = re.compile(r"\bredirect_uri\b")
_JS_REDIRECT_CHECK_RE = re.compile(r"\bredirect_uris\b[^;\n]{0,120}?\.\s*(?:includes|indexOf|some|find|has)\s*\(")
_JS_RETURN_NAME_RE = re.compile(r"\breturn\s+(?:await\s+)?([A-Za-z_$][\w$]*)(?=\s*[;\n}])")


def statement_end(text: str, start: int, window: int = JS_BINDING_WINDOW) -> int:
    stop = _STATEMENT_END_RE.search(text, start, start + window)
    return stop.start() if stop else min(len(text), start + window)


def js_bindings(js: JsFile) -> list[tuple[int, list[str], int, int]]:
    """Each `const|let|var` binding in file order: (start, names, value start, value end)."""
    text = js.text
    out: list[tuple[int, list[str], int, int]] = []
    for m in js.coded(JS_BINDING_RE):
        out.append((m.start(), [m.group(1)], m.end(), statement_end(text, m.end())))
    for m in js.coded(JS_DESTRUCTURE_RE):
        names: list[str] = []
        for item in m.group(1).split(","):
            local = item.split(":")[-1].split("=")[0].strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", local):
                names.append(local)
        out.append((m.start(), names, m.end(), statement_end(text, m.end())))
    return sorted(out)


def js_name_refs(js: JsFile, names: set[str]) -> list[re.Match[str]]:
    return [m for m in js.coded(JS_IDENT_RE) if m.group(1) in names] if names else []


def _js_guard(m: re.Match[str]) -> bool:
    if m.group(1) is not None:
        return GUARD_NAME_RE.search(m.group(1)) is not None
    return _ALLOW_LIST_RE.search(m.group(2)) is not None


def _js_cimd_findings(js: JsFile, rel: str) -> list[Finding]:
    text = js.text
    fetch_matches = [m for m in js.coded(_JS_FETCH_RE)]
    fetch_starts = [m.start() for m in fetch_matches]
    bindings = js_bindings(js)
    tainted: set[str] = set()
    for m in js.coded(JS_DESTRUCTURE_RE):  # const { client_id: clientId } = req.query
        for item in m.group(1).split(","):
            key, _sep, local = item.partition(":")
            if key.strip() == "client_id":
                tainted.add((local or key).split("=")[0].strip())
    cid_starts = sorted(m.start() for m in js.coded(_JS_CLIENT_ID_RE))
    for _start, names, vs, ve in bindings:
        lead = js_leading(js, vs, ve)
        if lead is None or first_at(fetch_starts, vs, ve) is not None:
            continue
        if first_at(cid_starts, *lead) is not None or any(
                m.group(1) in tainted for m in JS_IDENT_RE.finditer(text, *lead)):
            tainted.update(names)
    refs = Positions([*js.coded(_JS_CLIENT_ID_RE), *js_name_refs(js, tainted)])
    fetches: list[tuple[re.Match[str], int]] = []
    for m in fetch_matches:
        spans = js.index.args(m.end() - 1)
        lead = js_leading(js, *spans[0]) if spans and spans[0][0] < spans[0][1] else None
        if lead is not None and refs.first(*lead) is not None:
            fetches.append((m, js.index.close[m.end() - 1]))
    if not fetches:
        return []
    guards = Positions([m for m in js.coded(_JS_GUARD_RE) if _js_guard(m)])
    findings: list[Finding] = []
    for m, _close in fetches:
        if guards.first(max(0, m.start() - JS_GUARD_WINDOW), m.start()) is None:
            name = re.sub(r"\s+", "", next(g for g in m.groups() if g))
            findings.append(_fetch_finding(rel, name, js.line(m.start())))
    findings.extend(_js_check_findings(js, rel, fetches, bindings))
    return findings


def first_at(starts: list[int], start: int, end: int) -> int | None:
    """The first of the sorted `starts` in `start:end`, or None."""
    i = bisect_left(starts, start)
    return starts[i] if i < len(starts) and starts[i] < end else None


def _js_check_findings(js: JsFile, rel: str, fetches: list[tuple[re.Match[str], int]],
                       bindings: list[tuple[int, list[str], int, int]]) -> list[Finding]:
    text = js.text
    fetch_starts = [m.start() for m, _close in fetches]
    documents: set[str] = set()
    bound: dict[int, bool] = {}
    for _start, names, vs, ve in bindings:
        hit = first_at(fetch_starts, vs, ve)
        if hit is not None:
            documents.update(names)
            bound[hit] = True
        elif any(m.group(1) in documents for m in JS_IDENT_RE.finditer(text, vs, ve)):
            documents.update(names)
    if not documents:
        return []
    returns = Positions([m for m in js.coded(_JS_RETURN_NAME_RE) if m.group(1) in documents])
    compares = Positions(js.coded(_JS_CID_COMPARE_RE))
    redirect_reads = Positions(js.coded(_JS_REDIRECT_READ_RE))
    redirect_checks = Positions(js.coded(_JS_REDIRECT_CHECK_RE))
    findings: list[Finding] = []
    for m, close in fetches:
        if not bound.get(m.start()):
            continue
        start, end = m.start(), min(len(text), m.start() + JS_CHECK_WINDOW)
        if returns.first(close, end) is not None:
            continue
        missing: list[str] = []
        if compares.first(close, end) is None:
            missing.append("compares the document's client_id with the URL it was fetched from")
        if redirect_reads.first(max(0, start - JS_CHECK_WINDOW), end) is not None and \
                redirect_checks.first(close, end) is None:
            missing.append("checks the request's redirect_uri against the document's redirect_uris")
        if missing:
            findings.append(_checks_finding(rel, missing, js.line(start)))
    return findings


_JS_JSONWEBTOKEN_RE = re.compile(
    r"""\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s*(?:,\s*\{[^{}]{0,300}\})?\s*from\s*['"]jsonwebtoken['"]"""
    r"""|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]jsonwebtoken['"]\s*\)"""
)
_JS_JOSE_NS_RE = re.compile(
    r"""\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s*['"]jose['"]"""
    r"""|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]jose['"]\s*\)"""
)
_JS_NAMED_IMPORT_RE = re.compile(
    r"""\bimport\s*\{([^{}]{0,300})\}\s*from\s*['"](jsonwebtoken|jose)['"]"""
    r"""|\b(?:const|let|var)\s*\{([^{}]{0,300})\}\s*=\s*require\s*\(\s*['"](jsonwebtoken|jose)['"]\s*\)"""
)
_JS_JWT_CALL_RE = re.compile(r"(?<![\w$.])(?:([A-Za-z_$][\w$]*)\s*\.\s*)?(decode|verify|decodeJwt|jwtVerify)\s*\(")
_JS_NONE_ALG_RE = re.compile(r"""\balgorithms\s*:\s*\[[^\]]{0,200}?['"]none['"]""", re.IGNORECASE)


def _js_jwt_names(text: str) -> tuple[set[str], dict[str, str]]:
    """The namespaces bound to `jsonwebtoken` or `jose`, and the bare names imported
    from either, as local name -> the library's own name."""
    namespaces: set[str] = set()
    for m in _JS_JSONWEBTOKEN_RE.finditer(text):
        namespaces.add(m.group(1) or m.group(2))
    for m in _JS_JOSE_NS_RE.finditer(text):
        namespaces.add(m.group(1) or m.group(2))
    bare: dict[str, str] = {}
    for m in _JS_NAMED_IMPORT_RE.finditer(text):
        for item in (m.group(1) or m.group(3)).split(","):
            parts = re.split(r"\s+as\s+|\s*:\s*", item.strip())
            if parts and parts[0]:
                bare[parts[-1].strip()] = parts[0].strip()
    return namespaces, bare


def _js_ema_findings(js: JsFile, rel: str) -> list[Finding]:
    text = js.text
    namespaces, bare = _js_jwt_names(text)
    if not namespaces and not bare:
        return []
    calls: list[tuple[re.Match[str], str]] = []
    for m in js.coded(_JS_JWT_CALL_RE):
        receiver, method = m.group(1), m.group(2)
        if receiver is not None and receiver in namespaces:
            calls.append((m, method))
        elif receiver is None and bare.get(method) == method:
            calls.append((m, method))
    verifies = any(method in ("verify", "jwtVerify") for _m, method in calls)
    findings: list[Finding] = []
    for m, method in calls:
        if method in ("decode", "decodeJwt"):
            if not verifies:
                findings.append(_verify_finding(
                    rel, f"reads the assertion with {method}, which checks no signature, and never verifies it",
                    js.line(m.start())))
            continue
        what = _js_verify_gap(js, m, method)
        if what:
            findings.append(_verify_finding(rel, what, js.line(m.start())))
    return findings


def _js_verify_gap(js: JsFile, m: re.Match[str], method: str) -> str | None:
    text = js.text
    spans = [s for s in js.index.args(m.end() - 1) or [] if s[0] < s[1]]
    if len(spans) < 2:
        return None
    options = spans[2] if len(spans) > 2 else None
    if options is not None and text[options[0]] != "{":
        if method == "verify" and len(spans) == 3 and re.match(r"(?:async\s*)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)",
                                                               text[options[0]:options[0] + 40]):
            return f"verifies the assertion with {method} and no audience option"
        return None
    if options is None:
        return f"verifies the assertion with {method} and no audience option"
    if _JS_NONE_ALG_RE.search(text, options[0], options[1]):
        return f"verifies the assertion with {method} accepting the `none` algorithm, an unsigned token"
    props = js.props(options[0])
    if "audience" not in props and "..." not in props:
        return f"verifies the assertion with {method} and no audience option"
    return None


_JS_EXCHANGE_TYPE_PROP_RE = re.compile(r"""(?<![\w$])(?:requested_token_type|(['"])requested_token_type\1)\s*:""")
_JS_SET_EXCHANGE_TYPE_RE = re.compile(r"""\.\s*(?:append|set)\s*\(\s*(['"`])requested_token_type\1\s*,""")
_JS_AUDIENCE_KEY_RE = re.compile(r"""(['"`])audience\1""")


def _innermost_braces(js: JsFile, positions: list[int]) -> dict[int, int]:
    """Each position's innermost enclosing `{`, by one sweep over the file's braces."""
    text, close = js.text, js.index.close
    opens = sorted(o for o in close if text[o] == "{")
    out: dict[int, int] = {}
    stack: list[int] = []
    i = 0
    for pos in sorted(positions):
        while i < len(opens) and opens[i] < pos:
            stack.append(opens[i])
            i += 1
        while stack and close[stack[-1]] < pos:
            stack.pop()
        if stack:
            out[pos] = stack[-1]
    return out


def _js_id_jag(text: str, start: int, end: int) -> bool:
    return _ID_JAG_RE.search(text, start, end) is not None


def _js_exchange_findings(js: JsFile, rel: str) -> list[Finding]:
    text = js.text
    keys = js.coded(_JS_EXCHANGE_TYPE_PROP_RE)
    braces = _innermost_braces(js, [m.start() for m in keys])
    findings: list[Finding] = []
    seen: set[int] = set()
    for m in keys:
        brace = braces.get(m.start())
        if brace is None or brace in seen:
            continue
        seen.add(brace)
        props = js.props(brace)
        value = props.get("requested_token_type")
        if value is None or "..." in props or "audience" in props or not _js_id_jag(text, *value):
            continue
        findings.append(_audience_finding(rel, js.line(m.start())))
    audiences = Positions(js.coded(_JS_AUDIENCE_KEY_RE))
    for m in js.coded(_JS_SET_EXCHANGE_TYPE_RE):
        spans = js.index.args(text.index("(", m.start()))
        if not spans or len(spans) < 2 or not _js_id_jag(text, *spans[1]):
            continue
        if audiences.first(max(0, m.start() - JS_CHECK_WINDOW), m.start() + JS_CHECK_WINDOW) is None:
            findings.append(_audience_finding(rel, js.line(m.start())))
    return findings


def _js_findings(text: str, rel: str) -> list[Finding] | None:
    cimd = "client_id" in text and _AS_FILE_RE.search(text) is not None
    verifies = _JWT_BEARER in text and _ID_JAG_RE.search(text) is not None
    exchange = "requested_token_type" in text
    if not (cimd or verifies or exchange):
        return None
    js = JsFile(text)
    found: list[Finding] = []
    if cimd:
        found.extend(_js_cimd_findings(js, rel))
    if verifies:
        found.extend(_js_ema_findings(js, rel))
    if exchange:
        found.extend(_js_exchange_findings(js, rel))
    return found


# ---------------------------------------------------------------------------
# AAK-OAUTH-CIMD-003: committed client metadata documents
# ---------------------------------------------------------------------------

_DOCUMENT_KEYS = ("client_id", "client_name", "redirect_uris")
#: Problems listed in one finding's evidence; the rest are counted.
_SHOWN = 3


def _document_problems(data: dict) -> list[tuple[str, str]]:
    """What is wrong with a metadata document: (problem, the text to place it by)."""
    problems: list[tuple[str, str]] = []
    cid = data.get("client_id")
    if isinstance(cid, str):
        scheme, sep, rest = cid.partition("://")
        path = rest.split("/", 1)[1] if "/" in rest else ""
        if not sep or scheme.lower() != "https":
            problems.append((f"client_id `{cid[:120]}` is not an https URL", '"client_id"'))
        elif not re.split(r"[?#]", path, maxsplit=1)[0]:
            problems.append((f"client_id `{cid[:120]}` has no path", '"client_id"'))
    uris = data.get("redirect_uris")
    for uri in uris if isinstance(uris, list) else []:
        if not isinstance(uri, str):
            continue
        if "*" in uri:
            problems.append((f"redirect URI `{uri[:120]}` holds a wildcard", uri))
        elif uri[:7].lower() == "http://" and not is_loopback_url(uri):
            problems.append((f"redirect URI `{uri[:120]}` uses plain http to a remote host", uri))
    return problems


def _document_findings(text: str, path: Path, rel: str) -> list[Finding] | None:
    if '"redirect_uris"' not in text or '"client_name"' not in text or '"client_id"' not in text:
        return None
    try:
        data = loads_json(text, path)
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict) or not all(k in data for k in _DOCUMENT_KEYS):
        return []
    problems = _document_problems(data)
    if not problems:
        return []
    shown = "; ".join(p for p, _key in problems[:_SHOWN])
    more = f"; and {len(problems) - _SHOWN} more" if len(problems) > _SHOWN else ""
    line = find_line_number(text, problems[0][1]) or find_line_number(text, '"client_id"')
    return [make_finding(
        CIMD_DOCUMENT_RULE, rel,
        f"client ID metadata document: {shown}{more}",
        line,
    )]


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report authorization-server code that fetches a client ID metadata document
    without a private-address check or uses it unchecked, committed metadata
    documents with an insecure client_id or redirect URI, ID-JAG assertions
    accepted without signature or audience checks, and ID-JAG token-exchange
    requests with no audience.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path, rel, kind in project_files(project_root, lambda name: name.endswith(".json")):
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
            found = _document_findings(text, path, rel)
        if found is None:
            continue
        scanned.add(rel)
        findings.extend(sorted(found, key=lambda f: (f.line_number or 0, f.rule_id, f.evidence)))
    return findings, scanned

