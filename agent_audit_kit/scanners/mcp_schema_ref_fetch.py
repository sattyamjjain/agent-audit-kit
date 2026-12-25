"""AAK-MCP-TOOL-SCHEMA-REF-FETCH-001: an MCP client resolves the `$ref`s in a server's tool schema.

AgentCrew before 0.25.1 (CVE-2026-144453, CWE-918) listed a connected server's tools and, in
`MCPService._format_tool_definition`, passed each tool's `input_schema` to
`jsonref.replace_refs` with the library's default loader. A `$ref` is a URI, and that loader
fetches `http(s)` URIs and opens `file:` ones, so a server that put a local path or an internal
address in a tool schema had the client read it, with no prompt, and the result went into the
tool definition handed to the model. 0.25.1 passes a loader that raises on every document it is
asked for (fix commit 9b566e7). jsonschema's validators do the same by default: with no
`registry=`, a remote `$ref` is retrieved through `urlopen`, which opens `file:` URIs too.

Python files are read one at a time, by their syntax tree, and values are followed in them:

* a value **comes from a server's tool list** when it is the result of a `.list_tools()` or
  `.list_tools_mcp()` call or of `load_mcp_tools(...)`; a parameter annotated with MCP's `Tool`
  or `ListToolsResult` (from `mcp` or `mcp.types`) in a file that is an MCP client; or, in a file
  that sends a `tools/list` request itself (`{"method": "tools/list"}`), the `tools` key of
  anything;
* it is carried by assignment and unpacking, by any expression built from it (an attribute, a
  subscript, a call given it, a dict or list holding it), by `for`, `with` and comprehension
  targets, by item assignment and the container methods that store into a name (`append`,
  `extend`, `update`, `add`, `insert`, `setdefault`), by an attribute of `self` (once any
  function stores one there, every function in the file reads it), from module level into every
  function, and through the functions defined in the same file, both what they return and what
  they do with an argument;
* it **is resolved** where it reaches `jsonref.replace_refs`, `jsonref.loads`, `jsonref.load` or
  `JsonRef.replace_refs` with no `loader=`, or with a loader that fetches; jsonschema's
  `validate` or a `*Validator` class with no `registry=` or `resolver=`, or with a `referencing`
  `Registry` whose `retrieve=` fetches; or the legacy `RefResolver` (`from_schema` or the
  constructor's referrer) with no `handlers=`.

A loader or `retrieve` function fetches when it is the default (`jsonref.jsonloader`,
`JsonLoader()`) or a function or lambda defined in the file whose body calls `urlopen`,
`urlretrieve`, `open`, `read_text`, `read_bytes`, `jsonloader` or anything from `requests`,
`httpx`, `urllib.request`, `urllib3` or `aiohttp`, directly or through another function of the
file. One that calls none of them refuses, and one the file does not define is not read; either
stands the call down. A check made before the call (AgentCrew's fix also walks the schema and
refuses external refs) is not read: only the loader is.

TS/JS is read by pattern, not data flow: a call to `@apidevtools/json-schema-ref-parser`'s
`dereference`, `bundle` or `resolve` (on its default or namespace import, a `new` instance of it,
or a named import) whose arguments name `inputSchema`, `input_schema`, `outputSchema` or
`output_schema`, or a variable the file binds to an expression that does, in a file that calls
`.listTools(` or builds a `method: "tools/list"` request. It stands down on options that set
`external: false`, or turn off both the `http` and `file` resolvers (`false`, or `canRead:
false`), and on options it cannot judge: a name the file does not bind to an object literal, a
spread, or a resolver of the file's own (an object with a `read`).

Each function is read once per pattern of carried arguments, at most `_SUMMARIES_PER_FUNCTION`
patterns, to a call depth of `_CALL_DEPTH`; the file is read again while a pass stores a new
attribute of `self`, at most `_ROUNDS` passes; a loop body is read once.
"""

from __future__ import annotations

import ast
import os
import re
from bisect import bisect_left
from collections import ChainMap
from collections.abc import MutableMapping
from dataclasses import dataclass
from pathlib import Path

from agent_audit_kit.models import Finding

from ._helpers import SOURCE_MAX_BYTES, kept_dirs, make_finding, parse_python, read_text_capped, refusing_overflow, relative_posix, walk_nodes, walk_tree
from ._http_routes import TEST_FILE_RE, CodeIndex
from .websocket_server import _imported

RULE_ID = "AAK-MCP-TOOL-SCHEMA-REF-FETCH-001"
_CVE = "CVE-2026-144453, AgentCrew below 0.25.1"

# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

_PY_SINK_HINT_RE = re.compile(r"\b(?:jsonref|jsonschema|referencing)\b")
_PY_SOURCE_HINT_RE = re.compile(r"\blist_tools|tools/list|\bload_mcp_tools\b|\bmcp\b")
_LIST_METHODS = frozenset({"list_tools", "list_tools_mcp"})
_LISTERS = _LIST_METHODS | {"load_mcp_tools"}
_TOOL_TYPES = frozenset({"mcp.types.Tool", "mcp.Tool", "mcp.types.ListToolsResult", "mcp.ListToolsResult"})
_CLIENT_IMPORTS = ("mcp.client", "fastmcp.client", "fastmcp.Client", "langchain_mcp_adapters", "mcp.ClientSession")
_STORE_METHODS = frozenset({"append", "appendleft", "extend", "update", "add", "insert", "setdefault"})
_JSONREF_SINKS = frozenset({"jsonref.replace_refs", "jsonref.loads", "jsonref.load", "jsonref.JsonRef.replace_refs"})
_VALIDATE = frozenset({"jsonschema.validate", "jsonschema.validators.validate"})
_RESOLVER = frozenset({"jsonschema.RefResolver", "jsonschema.validators.RefResolver"})
_FETCH_CALLS = frozenset({"urlopen", "urlretrieve", "open", "read_text", "read_bytes", "jsonloader", "JsonLoader"})
_FETCH_MODULES = ("requests.", "httpx.", "urllib.request.", "urllib3.", "aiohttp.")
_SUMMARIES_PER_FUNCTION = 16
_CALL_DEPTH = 6
_ROUNDS = 3


@dataclass(frozen=True)
class _Value:
    """What an expression holds: something from a server's tool list (`source`: the line
    and how it was listed), and whether it is a `referencing` registry whose `retrieve`
    fetches (`fetcher`: the line it was built on)."""

    source: tuple[int, str] | None = None
    fetcher: int | None = None

    def __or__(self, other: _Value) -> _Value:
        return _Value(self.source or other.source, self.fetcher or other.fetcher)


_CLEAN = _Value()


@dataclass(frozen=True)
class _Hit:
    source: tuple[int, str]
    line: int
    api: str
    how: str


def _string(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _qualify(node: ast.AST, aliases: dict[str, str]) -> str:
    """`jsonref.replace_refs` for `jr.replace_refs` after `import jsonref as jr`; the bare
    name for one the file never imports (`open`); "" for a chain that starts at a call."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    parts.append(aliases.get(node.id, node.id))
    return ".".join(reversed(parts))


def _last(func: ast.AST) -> str:
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _is_self(node: ast.AST) -> bool:
    return isinstance(node, ast.Name) and node.id in ("self", "cls")


def _keyword(node: ast.Call, name: str) -> ast.expr | None:
    return next((kw.value for kw in node.keywords if kw.arg == name), None)


def _is_validator_class(q: str) -> bool:
    last = q.rsplit(".", 1)[-1]
    return q.startswith("jsonschema.") and last.endswith("Validator") and last != "Validator" \
        and ".protocols." not in q


class _Module:
    """The file: its functions, imports, and what it says about being an MCP client."""

    def __init__(self, tree: ast.Module) -> None:
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.every_function: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        self.lambdas: dict[str, ast.Lambda] = {}
        self.aliases: dict[str, str] = {}
        self.sends_tools_list = False
        lists_tools = False
        for node in walk_nodes(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, node)
                self.every_function.append(node)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        self.aliases[alias.asname] = alias.name
                    else:
                        top = alias.name.split(".")[0]
                        self.aliases.setdefault(top, top)
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for alias in node.names:
                    self.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.lambdas.setdefault(target.id, node.value)
            elif isinstance(node, ast.Dict):
                if any(_string(k) == "method" and _string(v) == "tools/list" for k, v in zip(node.keys, node.values)):
                    self.sends_tools_list = True
            elif isinstance(node, ast.keyword):
                if node.arg == "method" and _string(node.value) == "tools/list":
                    self.sends_tools_list = True
            elif isinstance(node, ast.Call) and _last(node.func) in _LISTERS:
                lists_tools = True
        self.every_function.sort(key=lambda f: (f.lineno, f.col_offset))
        self.client = lists_tools or self.sends_tools_list or any(
            q.startswith(_CLIENT_IMPORTS) for q in self.aliases.values())
        self.globals: MutableMapping[str, _Value] = {}
        self.fields: dict[str, tuple[int, str]] = {}
        self.grew = False
        self.summaries: dict[tuple[str, tuple[tuple[bool, bool], ...]], tuple[_Value, frozenset]] = {}
        self.counts: dict[str, int] = {}
        self.hits: dict[tuple[int, int], _Hit] = {}
        self._fetching: dict[str, bool] = {}
        self._annotated: dict[int, dict[str, tuple[int, str]]] = {}

    # -- what a parameter is declared to be --------------------------------------------

    def tool_params(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, tuple[int, str]]:
        """The parameters annotated with MCP's `Tool` or `ListToolsResult`, in a client file."""
        known = self._annotated.get(id(function))
        if known is not None:
            return known
        found: dict[str, tuple[int, str]] = {}
        if self.client:
            args = function.args
            for arg in args.posonlyargs + args.args + args.kwonlyargs:
                kind = self._tool_type(arg.annotation)
                if kind:
                    found[arg.arg] = (function.lineno, f"the MCP `{kind}` parameter `{arg.arg}`")
        self._annotated[id(function)] = found
        return found

    def _tool_type(self, annotation: ast.expr | None) -> str:
        if annotation is None:
            return ""
        inner: set[int] = set()
        for node in walk_nodes(annotation):
            if isinstance(node, ast.Attribute):
                inner.add(id(node.value))
            if id(node) in inner:
                continue  # a part of a longer dotted name, qualified with the whole of it
            if isinstance(node, (ast.Name, ast.Attribute)):
                q = _qualify(node, self.aliases)
                if q in _TOOL_TYPES:
                    return q.rsplit(".", 1)[-1]
            text = _string(node)
            if text:
                for word in re.findall(r"[A-Za-z_][\w.]*", text):
                    head, _, rest = word.partition(".")
                    q = self.aliases.get(head, head) + ("." + rest if rest else "")
                    if q in _TOOL_TYPES:
                        return q.rsplit(".", 1)[-1]
        return ""

    # -- whether a loader or retrieve function fetches ----------------------------------

    def fetches(self, node: ast.expr) -> bool | None:
        """True when a loader or `retrieve` fetches what it is asked for, False when it is
        the file's own and fetches nothing, None when it is not the file's to read."""
        if isinstance(node, ast.Lambda):
            return self._body_fetches(node, "")
        if isinstance(node, ast.Call):
            q = _qualify(node.func, self.aliases)
            if q.endswith("JsonLoader"):
                return True
            if q == "functools.partial" and node.args:
                return self.fetches(node.args[0])
            return None
        q = _qualify(node, self.aliases)
        if q.rsplit(".", 1)[-1] == "jsonloader":
            return True
        name = node.attr if isinstance(node, ast.Attribute) and _is_self(node.value) else \
            node.id if isinstance(node, ast.Name) else ""
        if name in self.functions:
            return self._function_fetches(name)
        if name in self.lambdas:
            return self._body_fetches(self.lambdas[name], "")
        return None

    def _function_fetches(self, name: str) -> bool:
        known = self._fetching.get(name)
        if known is not None:
            return known
        self._fetching[name] = False  # a recursive call reads as fetching nothing
        verdict = self._body_fetches(self.functions[name], name)
        self._fetching[name] = verdict
        return verdict

    def _body_fetches(self, body: ast.AST, own: str) -> bool:
        for node in walk_nodes(body):
            if not isinstance(node, ast.Call):
                continue
            q = _qualify(node.func, self.aliases)
            last = _last(node.func)
            if last in _FETCH_CALLS or q.startswith(_FETCH_MODULES):
                return True
            callee = last if isinstance(node.func, ast.Name) or (
                isinstance(node.func, ast.Attribute) and _is_self(node.func.value)) else ""
            if callee and callee != own and callee in self.functions and self._function_fetches(callee):
                return True
        return False

    def store(self, attr: str, value: _Value) -> None:
        if value.source and attr not in self.fields:
            self.fields[attr] = value.source
            self.grew = True


class _Function:
    """One reading of a function's body (or the module's) with given argument values."""

    def __init__(self, module: _Module, depth: int, env: MutableMapping[str, _Value]) -> None:
        self.module = module
        self.depth = depth
        self.env = env
        self.returned = _CLEAN

    # -- statements ------------------------------------------------------------------

    def block(self, stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            self.statement(stmt)

    def statement(self, stmt: ast.stmt) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(stmt, ast.If):
            self.if_(stmt)
            return
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            value = self.eval(stmt.value) if stmt.value is not None else _CLEAN
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            for target in targets:
                self.bind(target, value, augment=isinstance(stmt, ast.AugAssign))
            return
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            self.bind(stmt.target, self.eval(stmt.iter))
            self.block(stmt.body)
            self.block(stmt.orelse)
            return
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                value = self.eval(item.context_expr)
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, value)
            self.block(stmt.body)
            return
        if isinstance(stmt, ast.Return):
            if stmt.value is not None:
                self.returned = self.returned | self.eval(stmt.value)
            return
        # While, Try, TryStar, Match, Expr and the rest: their expressions, then their blocks.
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self.eval(child)
            elif isinstance(child, ast.stmt):
                self.statement(child)
            else:
                for inner in ast.iter_child_nodes(child):  # an except handler or a match case
                    if isinstance(inner, ast.stmt):
                        self.statement(inner)
                    elif isinstance(inner, ast.expr):
                        self.eval(inner)

    def if_(self, stmt: ast.If) -> None:
        """Both branches are read, each into a layer of its own over the values before the
        `if`, so an `if` costs what its branches change; afterwards a name holds what either
        branch left in it."""
        self.eval(stmt.test)
        saved = self.env
        self.env = ChainMap({}, saved)
        self.block(stmt.body)
        body_changes = self.env.maps[0]
        self.env = ChainMap({}, saved)
        self.block(stmt.orelse)
        else_changes = self.env.maps[0]
        self.env = saved
        for changes in (else_changes, body_changes):
            for name, value in changes.items():
                saved[name] = saved.get(name, _CLEAN) | value

    def bind(self, target: ast.AST, value: _Value, augment: bool = False) -> None:
        if isinstance(target, ast.Name):
            self.env[target.id] = (self.env.get(target.id, _CLEAN) | value) if augment else value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.bind(item, value, augment)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, value, augment)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            self.store_into(target, value)

    def store_into(self, target: ast.AST, value: _Value) -> None:
        """`self.cache[k] = v`, `obj.tools = v`, `cache.append(v)`: the value goes into the
        attribute of `self` the chain starts with, or into the name it starts at."""
        if not (value.source or value.fetcher):
            return
        attr = ""
        node = target
        while isinstance(node, (ast.Attribute, ast.Subscript)):
            if isinstance(node, ast.Attribute) and _is_self(node.value):
                attr = node.attr
            node = node.value
        if attr:
            self.module.store(attr, value)
        elif isinstance(node, ast.Name) and not _is_self(node):
            self.env[node.id] = self.env.get(node.id, _CLEAN) | value

    # -- expressions -----------------------------------------------------------------

    def eval(self, node: ast.AST | None) -> _Value:
        if node is None:
            return _CLEAN
        if isinstance(node, ast.Name):
            return self.env.get(node.id, _CLEAN)
        if isinstance(node, ast.Attribute):
            if _is_self(node.value):
                stored = self.module.fields.get(node.attr)
                return _Value(source=stored) if stored else _CLEAN
            return self.eval(node.value)
        if isinstance(node, ast.Subscript):
            value = self.eval(node.value)
            self.eval(node.slice)
            if self.module.sends_tools_list and _string(node.slice) == "tools":
                return value | _Value(source=(node.lineno, "the `tools` of a `tools/list` response"))
            return value
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, ast.Lambda):
            return _CLEAN
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            return self.comprehension(node)
        if isinstance(node, ast.NamedExpr):
            value = self.eval(node.value)
            self.bind(node.target, value)
            return value
        value = _CLEAN
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                value = value | self.eval(child)
        return value

    def comprehension(self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp) -> _Value:
        saved = self.env
        self.env = ChainMap({}, saved)
        for generator in node.generators:
            self.bind(generator.target, self.eval(generator.iter))
            for condition in generator.ifs:
                self.eval(condition)
        if isinstance(node, ast.DictComp):
            value = self.eval(node.key) | self.eval(node.value)
        else:
            value = self.eval(node.elt)
        self.env = saved
        return value

    def call(self, node: ast.Call) -> _Value:
        func = node.func
        args = [self.eval(arg) for arg in node.args]
        kwargs = {kw.arg: self.eval(kw.value) for kw in node.keywords}
        receiver = self.eval(func.value) if isinstance(func, ast.Attribute) else _CLEAN
        callee = self.eval(func) if isinstance(func, (ast.Call, ast.Subscript)) else _CLEAN
        q = _qualify(func, self.module.aliases)
        last = _last(func)
        carried = receiver | callee
        for value in args + list(kwargs.values()):
            carried = carried | value
        if isinstance(func, ast.Attribute) and last in _LIST_METHODS:
            return _Value(source=(node.lineno, f"the `{last}()` result"))
        if last == "load_mcp_tools":
            return _Value(source=(node.lineno, "the `load_mcp_tools()` result"))
        if self.module.sends_tools_list and last == "get" and isinstance(func, ast.Attribute) \
                and node.args and _string(node.args[0]) == "tools":
            return receiver | _Value(source=(node.lineno, "the `tools` of a `tools/list` response"))
        if isinstance(func, ast.Attribute) and last in _STORE_METHODS:
            stored = _CLEAN
            for value in args + list(kwargs.values()):
                stored = stored | value
            self.store_into(func, stored)
        self.sink(node, q, args, kwargs)
        if q.startswith("referencing.") and q.endswith(".Registry"):
            retrieve = _keyword(node, "retrieve")
            if retrieve is not None and self.module.fetches(retrieve):
                return _Value(fetcher=node.lineno)
        if last in self.module.functions and isinstance(func, (ast.Name, ast.Attribute)):
            returned = self.invoke(self.module.functions[last], node, args, kwargs)
            if returned is not None:
                return returned
        return carried

    def invoke(self, function: ast.FunctionDef | ast.AsyncFunctionDef, node: ast.Call,
               args: list[_Value], kwargs: dict[str | None, _Value]) -> _Value | None:
        """What a function in this file returns, read with the values its arguments carry;
        None when it is not read (too deep, or read with too many patterns already)."""
        if self.depth >= _CALL_DEPTH:
            return None
        spec = function.args
        params = [a.arg for a in spec.posonlyargs + spec.args]
        if params and params[0] in ("self", "cls") and isinstance(node.func, ast.Attribute):
            params = params[1:]
        names = params + [a.arg for a in spec.kwonlyargs]
        given: dict[str, _Value] = dict(zip(params, args[: len(node.args)]))
        for name, value in kwargs.items():
            if name in names:
                given[name] = value
        for name, source in self.module.tool_params(function).items():
            if name in names and not given.get(name, _CLEAN).source:
                given[name] = _Value(source=source)
        carried = [given.get(name, _CLEAN) for name in names]
        # Keyed by which arguments carry what, not by where they were read, so every call
        # site with the same pattern shares one reading; the caller's provenance is put back.
        pattern = tuple((v.source is not None, v.fetcher is not None) for v in carried)
        key = (f"{function.name}:{function.lineno}", pattern)
        stored = self.module.summaries.get(key)
        if stored is None:
            count = self.module.counts.get(key[0], 0)
            if count >= _SUMMARIES_PER_FUNCTION:
                return None
            self.module.counts[key[0]] = count + 1
            self.module.summaries[key] = (_CLEAN, frozenset())  # a recursive call reads as clean
            inner = _Function(self.module, self.depth + 1, ChainMap(dict(given), self.module.globals))
            inner.block(function.body)
            stored = (inner.returned, frozenset(v.source for v in carried if v.source))
            self.module.summaries[key] = stored
        summary, from_args = stored
        caller = next((v.source for v in carried if v.source), None)
        if summary.source in from_args and caller:
            return _Value(source=caller, fetcher=summary.fetcher)
        return summary

    # -- the resolvers -----------------------------------------------------------------

    def sink(self, node: ast.Call, q: str, args: list[_Value], kwargs: dict[str | None, _Value]) -> None:
        if not q:
            if isinstance(node.func, ast.Call) and _qualify(node.func.func, self.module.aliases).startswith(
                    "jsonschema.") and _last(node.func.func) == "validator_for":
                self.validator(node, "jsonschema.validators.validator_for(...)", self.arg(node, args, kwargs, 0, "schema"),
                               kwargs)
            return
        if q in _JSONREF_SINKS:
            document = self.arg(node, args, kwargs, 0, "obj") | self.arg(node, args, kwargs, 0, "s") \
                | self.arg(node, args, kwargs, 0, "fp")
            if document.source is None or None in kwargs:
                return
            loader = _keyword(node, "loader")
            if loader is None:
                how = "with jsonref's default loader, which fetches `http(s)` URIs and opens `file:` ones"
            elif self.module.fetches(loader):
                how = "with a loader of the file's own that fetches"
            else:
                return
            self.hit(node, document, q, how)
        elif q in _VALIDATE:
            self.validator(node, q, self.arg(node, args, kwargs, 1, "schema"), kwargs)
        elif _is_validator_class(q):
            self.validator(node, q, self.arg(node, args, kwargs, 0, "schema"), kwargs)
        elif q in _RESOLVER or (q.endswith(".from_schema") and q[: -len(".from_schema")] in _RESOLVER):
            schema = self.arg(node, args, kwargs, 0, "schema") if q.endswith(".from_schema") \
                else self.arg(node, args, kwargs, 1, "referrer")
            if schema.source and "handlers" not in kwargs and None not in kwargs:
                self.hit(node, schema, q, "with its default handlers, which fetch `http(s)` and open `file:` URIs")

    def validator(self, node: ast.Call, api: str, schema: _Value, kwargs: dict[str | None, _Value]) -> None:
        if schema.source is None or None in kwargs or "resolver" in kwargs:
            return
        registry = kwargs.get("registry")
        if registry is None:
            how = "with jsonschema's default registry, which retrieves a remote `$ref` through `urlopen`"
        elif registry.fetcher:
            how = f"with the `referencing` registry built on line {registry.fetcher}, whose `retrieve` fetches"
        else:
            return
        self.hit(node, schema, api, how)

    @staticmethod
    def arg(node: ast.Call, args: list[_Value], kwargs: dict[str | None, _Value], index: int, name: str) -> _Value:
        positional = [a for a, n in zip(args, node.args) if not isinstance(n, ast.Starred)]
        if index < len(positional) and len(positional) == len(node.args):
            return positional[index]
        return kwargs.get(name, _CLEAN)

    def hit(self, node: ast.Call, value: _Value, api: str, how: str) -> None:
        key = (node.lineno, node.col_offset)
        if value.source and key not in self.module.hits:
            self.module.hits[key] = _Hit(value.source, node.lineno, api, how)


def _analyse(tree: ast.Module) -> list[_Hit]:
    module = _Module(tree)
    for _ in range(_ROUNDS):
        module.grew = False
        module.summaries.clear()
        module.counts.clear()
        module.globals = {}
        top = _Function(module, 0, module.globals)
        top.block(tree.body)
        for function in module.every_function:
            given = {name: _Value(source=source) for name, source in module.tool_params(function).items()}
            reader = _Function(module, 0, ChainMap(given, module.globals))
            reader.block(function.body)
        if not module.grew:
            break
    return sorted(module.hits.values(), key=lambda h: (h.line, h.api))


def _py_finding(rel: str, hit: _Hit) -> Finding:
    line, label = hit.source
    return make_finding(
        RULE_ID, rel,
        f"line {line} takes {label}, and line {hit.line} hands a schema from it to `{hit.api}` {hit.how}: "
        f"a `$ref` a connected MCP server puts in a tool schema makes this client fetch internal URLs and "
        f"read local files with no approval ({_CVE})",
        hit.line,
    )


def _python_findings(rel: str, text: str, path: Path) -> list[Finding] | None:
    """The file's findings, or None when it was not parsed."""
    try:
        tree = parse_python(text, path)
    except (SyntaxError, ValueError):
        return None
    hits: list[_Hit] = []
    with refusing_overflow(path):
        hits = walk_tree(_analyse, tree)
    return [_py_finding(rel, hit) for hit in hits]


# ---------------------------------------------------------------------------
# TS/JS: a pattern reader, not data flow
# ---------------------------------------------------------------------------

_JS_EXTS = (".ts", ".tsx", ".js", ".mjs", ".cjs", ".mts", ".cts")
_JS_TEST_NAME_RE = re.compile(r"\.(?:test|spec)\.[cm]?[jt]sx?$|\.d\.[cm]?ts$")
_REFPARSER_SOURCE_RE = re.compile(
    r"""(\bfrom|\brequire\s*\(|\bimport\s*\()\s*["'](?:@apidevtools/)?json-schema-ref-parser["']""")
_JS_CLIENT_RE = re.compile(r"""\.\s*listTools\s*\(|\bmethod\s*:\s*["'`]tools/list["'`]""")
_JS_SCHEMA_RE = re.compile(r"\b(?:inputSchema|input_schema|outputSchema|output_schema)\b")
_REFPARSER_METHODS = frozenset({"dereference", "bundle", "resolve"})
_REFPARSER_CLASSES = frozenset({"$RefParser", "default", "RefParser"})
_METHOD_CALL_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*(dereference|bundle|resolve)\s*\(")
_NEW_CALL_RE = re.compile(r"(?<![\w$.])new\s+([A-Za-z_$][\w$]*)\s*\(\s*\)\s*\.\s*(dereference|bundle|resolve)\s*\(")
_FUNC_CALL_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(")
# A binding's name, then (through `_Stops`) the `=` after its type annotation, if any.
_BINDING_RE = re.compile(r"(?<![\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*")
_DESTRUCTURE_RE = re.compile(r"(?<![\w$.])(?:const|let|var)\s*\{([^{}]*)\}\s*")
_STOP_RE = re.compile(r"[=;\n]")
_BLANKS_RE = re.compile(r"\s*")
_DESTRUCTURE_ITEM_RE = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*(?::\s*([A-Za-z_$][\w$]*))?")
_NEW_INSTANCE_RE = re.compile(r"new\s+([A-Za-z_$][\w$]*)\s*\(")
_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")
_EXPRESSION_END_RE = re.compile(r"[;\n]")
_EXTERNAL_OFF_RE = re.compile(r"""["']?\bexternal["']?\s*:\s*false\b""")
_HTTP_OFF_RE = re.compile(r"""["']?\bhttps?["']?\s*:\s*(?:false\b|\{[^{}]*?\bcanRead["']?\s*:\s*false\b)""")
_FILE_OFF_RE = re.compile(r"""["']?\bfile["']?\s*:\s*(?:false\b|\{[^{}]*?\bcanRead["']?\s*:\s*false\b)""")
_OWN_RESOLVER_RE = re.compile(r"""["']?\b(?:https?|file)["']?\s*:\s*\{[^{}]*?\bread\s*[(:]""")
_SPREAD_RE = re.compile(r"\.\.\.")


class _Positions:
    """Where a pattern matches in the file's code, for an is-there-one-between lookup."""

    def __init__(self, pattern: re.Pattern[str], index: CodeIndex) -> None:
        self.starts = [m.start() for m in pattern.finditer(index.text) if index.in_code(m.start())]

    def within(self, start: int, end: int) -> bool:
        at = bisect_left(self.starts, start)
        return at < len(self.starts) and self.starts[at] < end


class _Stops:
    """The first match of a pattern at or after a position. Asked in increasing order, as
    the bindings of a file are, each stretch of the file is searched once: a line of many
    bindings with no stop in it costs the line once, not once per binding."""

    def __init__(self, pattern: re.Pattern[str], text: str) -> None:
        self.pattern = pattern
        self.text = text
        self.asked = len(text) + 1
        self.found = -1

    def at_or_after(self, pos: int) -> int:
        if not self.asked <= pos <= self.found:
            m = self.pattern.search(self.text, pos)
            self.asked, self.found = pos, m.start() if m else len(self.text)
        return self.found


class _JsFile:
    def __init__(self, text: str) -> None:
        self.text = text
        self.index = CodeIndex(text)
        whole, named = _imported(text, _REFPARSER_SOURCE_RE)
        self.classes = whole | {local for local, name in named.items() if name in _REFPARSER_CLASSES}
        self.functions = {local: name for local, name in named.items() if name in _REFPARSER_METHODS}
        self.schema_words = _Positions(_JS_SCHEMA_RE, self.index)
        self.bindings: dict[str, list[int]] = {}
        self.schema_names: set[str] = set()
        self.instances: set[str] = set()
        stops = _Stops(_STOP_RE, text)
        ends = _Stops(_EXPRESSION_END_RE, text)
        for m in _BINDING_RE.finditer(text):
            rhs = self._assigned(m.end(), stops)
            if rhs is None or not self.index.in_code(m.start()):
                continue
            name = m.group(1)
            self.bindings.setdefault(name, []).append(rhs)
            start, end = self.extent(rhs, ends)
            if self.schema_words.within(start, end):
                self.schema_names.add(name)
            new = _NEW_INSTANCE_RE.match(text, rhs)
            if new and new.group(1) in self.classes:
                self.instances.add(name)
        for m in _DESTRUCTURE_RE.finditer(text):
            if self._assigned(m.end(), stops) is None or not self.index.in_code(m.start()):
                continue
            for item in m.group(1).split(","):
                parts = _DESTRUCTURE_ITEM_RE.match(item)
                if parts and _JS_SCHEMA_RE.fullmatch(parts.group(1)):
                    self.schema_names.add(parts.group(2) or parts.group(1))
        self.refusals = {
            "external": _Positions(_EXTERNAL_OFF_RE, self.index),
            "http": _Positions(_HTTP_OFF_RE, self.index),
            "file": _Positions(_FILE_OFF_RE, self.index),
            "own": _Positions(_OWN_RESOLVER_RE, self.index),
            "spread": _Positions(_SPREAD_RE, self.index),
        }

    def _assigned(self, after: int, stops: _Stops) -> int | None:
        """Where the value starts for a binding whose name (or pattern) ends at `after`:
        past an optional `: Type` and the `=`; None when no `=` comes before the line or
        statement ends, or it is `==` or `=>`."""
        if self.text[after:after + 1] not in (":", "="):
            return None
        stop = stops.at_or_after(after)
        if self.text[stop:stop + 1] != "=" or self.text[stop + 1:stop + 2] in ("=", ">"):
            return None
        blanks = _BLANKS_RE.match(self.text, stop + 1)
        return blanks.end() if blanks else stop + 1

    def extent(self, start: int, ends: _Stops | None = None) -> tuple[int, int]:
        """Where the expression starting at `start` ends: a bracketed one at its partner,
        anything else at the end of its line or statement."""
        close = self.index.close.get(start) if self.text[start:start + 1] in "{([" else None
        if close is not None:
            return start, close + 1
        if ends is not None:
            return start, ends.at_or_after(start)
        end = _EXPRESSION_END_RE.search(self.text, start)
        return start, end.start() if end else len(self.text)

    def binding_before(self, name: str, at: int) -> int | None:
        positions = self.bindings.get(name, [])
        before = bisect_left(positions, at)
        return positions[before - 1] if before else None

    def is_schema(self, start: int, end: int) -> bool:
        if self.schema_words.within(start, end):
            return True
        return end - start <= 200 and bool(_IDENT_RE.fullmatch(self.text, start, end)) \
            and self.text[start:end] in self.schema_names

    def options_verdict(self, spans: list[tuple[int, int]], at: int) -> str | None:
        """None when the options refuse external refs or cannot be judged; else what is left on."""
        if not spans:
            return "its `http` and `file` resolvers on by default"
        start, end = spans[0]
        if self.text[start:end] in ("undefined", "null"):
            return "its `http` and `file` resolvers on by default"
        if self.text[start:start + 1] != "{":
            if end - start > 200 or not _IDENT_RE.fullmatch(self.text, start, end):
                return None
            bound = self.binding_before(self.text[start:end], at)
            if bound is None or self.text[bound:bound + 1] != "{":
                return None
            start, end = self.extent(bound)
        r = self.refusals
        if r["external"].within(start, end):
            return None
        http_off, file_off = r["http"].within(start, end), r["file"].within(start, end)
        if http_off and file_off:
            return None
        if r["own"].within(start, end) or r["spread"].within(start, end):
            return None
        if http_off:
            return "its `file` resolver left on"
        if file_off:
            return "its `http` resolver left on"
        return "options that leave its `http` and `file` resolvers on"

    def calls(self) -> list[tuple[int, str, int]]:
        """(start, method, paren) of each call into json-schema-ref-parser."""
        found: list[tuple[int, str, int]] = []
        receivers = self.classes | self.instances
        for m in _METHOD_CALL_RE.finditer(self.text):
            if m.group(1) in receivers:
                found.append((m.start(), m.group(2), m.end() - 1))
        for m in _NEW_CALL_RE.finditer(self.text):
            if m.group(1) in self.classes:
                found.append((m.start(), m.group(2), m.end() - 1))
        if self.functions:
            for m in _FUNC_CALL_RE.finditer(self.text):
                if m.group(1) in self.functions and not self.text[max(0, m.start() - 9):m.start()].rstrip().endswith(
                        "function"):
                    found.append((m.start(), self.functions[m.group(1)], m.end() - 1))
        return sorted(f for f in found if self.index.in_code(f[0]))


def _js_findings(rel: str, text: str) -> list[Finding]:
    js = _JsFile(text)
    findings: list[Finding] = []
    for start, method, paren in js.calls():
        spans = js.index.args(paren)
        if not spans:
            continue
        schema_at = next((i for i, (s, e) in enumerate(spans) if js.is_schema(s, e)), None)
        if schema_at is None:
            continue
        left_on = js.options_verdict(list(spans[schema_at + 1:]), start)
        if left_on is None:
            continue
        s, e = spans[schema_at]
        shown = text[s:e] if e - s <= 60 else text[s:s + 57] + "..."
        line = js.index.line_of(start)
        findings.append(make_finding(
            RULE_ID, rel,
            f"line {line} hands `{shown}`, a tool schema in a file that lists an MCP server's tools, to "
            f"json-schema-ref-parser's `{method}` with {left_on}: a `$ref` a connected server puts in a tool "
            f"schema makes this client fetch internal URLs and read local files with no approval (read by "
            f"pattern; the Python shape is {_CVE})",
            line,
        ))
    return findings


# ---------------------------------------------------------------------------
# The walk
# ---------------------------------------------------------------------------


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report MCP client code that resolves the `$ref`s in a server's tool schemas with a
    resolver that fetches URLs and opens local files.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for filename in sorted(filenames):
            js = filename.endswith(_JS_EXTS)
            if not js and not filename.endswith(".py"):
                continue
            path = Path(dirpath) / filename
            rel = relative_posix(path, project_root)
            if TEST_FILE_RE.search(rel) or (js and _JS_TEST_NAME_RE.search(filename)):
                continue
            try:
                text = read_text_capped(path, SOURCE_MAX_BYTES, errors="replace")
            except OSError:
                continue
            if js:
                if not (_REFPARSER_SOURCE_RE.search(text) and _JS_CLIENT_RE.search(text)):
                    continue
                scanned.add(rel)
                findings.extend(_js_findings(rel, text))
                continue
            if not (_PY_SINK_HINT_RE.search(text) and _PY_SOURCE_HINT_RE.search(text)):
                continue
            scanned.add(rel)
            found = _python_findings(rel, text, path)
            if found:
                findings.extend(found)
    return findings, scanned


__all__ = ["RULE_ID", "scan"]
