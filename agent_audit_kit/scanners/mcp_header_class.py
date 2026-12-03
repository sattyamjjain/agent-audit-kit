"""AAK-MCP-HEADER-CLASS-001: a request header chooses the class a server imports and runs.

joinly before 0.5.4 (CVE-2026-142487, CWE-470) read a `joinly-settings` request header,
validated it into its Settings model, and passed the provider names in it to `_resolve`,
which split a dotted path with `rpartition(".")`, imported the module with
`importlib.import_module` and took the class with `getattr`; the server then built it with
the header's arguments. A caller who reached the port named `subprocess.Popen`. 0.5.4 refuses
dotted paths and builds the module name from a fixed package.

This module reads one Python file at a time, by its syntax tree, and follows values in it:

* a **header value** is read from a request's headers: `.headers` on `request`, `req`, `conn`,
  `websocket`, `ws` or `self.request`, on a call whose name speaks of a request
  (`get_http_request()`, `_current_http_request.get()`), or `scope["headers"]`;
* it is carried by assignment (unpacking included), by any expression built from it
  (`json.loads`, `Model.model_validate`, a dict field, `.get`, `.rpartition`, an f-string),
  by a `for` or `with` target, and through a function defined in the same file, both what it
  returns and what it does with an argument that carries one;
* it **resolves** a name at `importlib.import_module`, `__import__`, `pydoc.locate` or
  `importlib.util.find_spec` given one, and at `getattr(module, name)` given one as the name on
  a module the file imported or resolved (an attribute of a resolved module resolves too);
* the rule fires where a resolved value is called or instantiated, in the same file.

It stands down when the name is checked first: a membership test against a literal
collection, or a name bound to one at module level, that refuses (`raise` or `return`) when
the name is not in it, or that guards the import; a lookup in a literal dict (`PROVIDERS[name]`,
`PROVIDERS.get(name)`), whose values are the file's own; and a module name built with a
literal package prefix (`f"myapp.plugins.{name}"`), which keeps the import inside that package.

Same-file only: joinly itself reads the header in `server.py` and resolves the class in
`container.py`, which this rule does not follow; the `joinly` version pin reports it. Each
function is read once per pattern of carried arguments, at most `_SUMMARIES_PER_FUNCTION`
patterns, and to a call depth of `_CALL_DEPTH`; a loop body is read once, so a value that
reaches an earlier line only on the loop's next turn is not followed.
"""

from __future__ import annotations

import ast
import re
from collections import ChainMap
from collections.abc import MutableMapping
from dataclasses import dataclass
from pathlib import Path

from agent_audit_kit.models import Finding

from ._helpers import SOURCE_MAX_BYTES, kept_dirs, make_finding, parse_python, read_text_capped, refusing_overflow, walk_tree
from ._http_routes import TEST_FILE_RE

RULE_ID = "AAK-MCP-HEADER-CLASS-001"
_HINT_RE = re.compile(r"\bheaders\b")
_SINK_HINT_RE = re.compile(r"\bimport_module\b|__import__|\blocate\b|\bfind_spec\b|\bgetattr\b")
_REQUEST_NAMES = frozenset({"request", "req", "conn", "connection", "websocket", "ws"})
_IMPORTERS = frozenset({"import_module", "__import__", "locate", "find_spec"})
_REFUSALS = (ast.Raise, ast.Return, ast.Continue, ast.Break)
_SUMMARIES_PER_FUNCTION = 16
_CALL_DEPTH = 6


@dataclass(frozen=True)
class _Value:
    """What an expression holds: a header value (`header`: the line and name it was read
    at), and whether it is a resolved module or class (`resolved`: the line of the import)."""

    header: tuple[int, str] | None = None
    resolved: int | None = None

    def __or__(self, other: _Value) -> _Value:
        return _Value(self.header or other.header, self.resolved or other.resolved)


_CLEAN = _Value()


@dataclass(frozen=True)
class _Hit:
    header: tuple[int, str]
    resolved: int
    called: int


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


class _Module:
    """The file: its functions, its imported modules and its literal collections."""

    def __init__(self, tree: ast.Module) -> None:
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.modules: set[str] = set()
        self.literals: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, node)
            elif isinstance(node, ast.Import):
                self.modules.update((alias.asname or alias.name).split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                self.modules.update(alias.asname or alias.name for alias in node.names)
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None and _literal(node.value):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                self.literals.update(t.id for t in targets if isinstance(t, ast.Name))
        self.summaries: dict[tuple[str, tuple[tuple[bool, bool], ...]], tuple[_Value, frozenset]] = {}
        self.counts: dict[str, int] = {}
        self.hits: list[_Hit] = []


def _literal(node: ast.AST) -> bool:
    """A literal set, frozenset, list, tuple or dict of constants, or a call building one."""
    if isinstance(node, ast.Call) and _name(node.func) in ("frozenset", "set", "tuple", "list", "dict") and node.args:
        node = node.args[0]
    if isinstance(node, (ast.Set, ast.List, ast.Tuple)):
        return all(isinstance(item, ast.Constant) for item in node.elts)
    if isinstance(node, ast.Dict):
        return all(isinstance(k, ast.Constant) for k in node.keys if k is not None)
    return False


def _is_request(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return node.id in _REQUEST_NAMES
    if isinstance(node, ast.Attribute):
        return node.attr == "request"
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "get" and "request" in _name(func.value).lower():
            return True
        return "request" in _name(func).lower()
    return False


def _header_source(node: ast.AST) -> str | None:
    """The header name (or `*` for the whole mapping) a node reads, or None."""
    if isinstance(node, ast.Attribute) and node.attr == "headers" and _is_request(node.value):
        return "*"
    if isinstance(node, ast.Subscript) and _name(node.value) == "scope" and _string(node.slice) == "headers":
        return "*"
    return None


def _header_label(node: ast.AST) -> str:
    """`joinly-settings` for `request.headers.get("joinly-settings")`, else `*`."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
        key = _string(node.args[0])
        if key and _header_source(node.func.value):
            return key
    if isinstance(node, ast.Subscript):
        key = _string(node.slice)
        if key and _header_source(node.value):
            return key
    return "*"


def _constrained(node: ast.AST) -> bool:
    """A module name built with a literal package prefix: `f"app.plugins.{x}"`, `"app." + x`."""
    if isinstance(node, ast.JoinedStr) and node.values:
        head = _string(node.values[0])
        return bool(head) and "." in head  # type: ignore[operator]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        head = _string(node.left)
        return bool(head) and "." in head  # type: ignore[operator]
    return False


class _Function:
    """One reading of a function's body with given argument values."""

    def __init__(self, module: _Module, depth: int) -> None:
        self.module = module
        self.depth = depth
        self.env: MutableMapping[str, _Value] = {}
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
        if isinstance(stmt, ast.While):
            self.eval(stmt.test)
            self.block(stmt.body)
            self.block(stmt.orelse)
            return
        if isinstance(stmt, ast.Try) or type(stmt).__name__ == "TryStar":
            self.block(stmt.body)  # type: ignore[attr-defined]
            for handler in stmt.handlers:  # type: ignore[attr-defined]
                self.block(handler.body)
            self.block(stmt.orelse)  # type: ignore[attr-defined]
            self.block(stmt.finalbody)  # type: ignore[attr-defined]
            return
        if isinstance(stmt, ast.Return):
            if stmt.value is not None:
                self.returned = self.returned | self.eval(stmt.value)
            return
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self.eval(child)

    def if_(self, stmt: ast.If) -> None:
        """A membership test against a literal collection clears the name it tests: after
        an `if name not in ALLOWED:` that refuses, and inside an `if name in ALLOWED:`."""
        self.eval(stmt.test)
        checked, positive = self.allow_test(stmt.test)
        # Each branch writes into a layer of its own over the values before the `if`, so an
        # `if` costs what its branches change, not a copy of every value in the function.
        saved = self.env
        self.env = ChainMap({}, saved)
        if checked is not None and positive:
            self.env[checked] = _CLEAN
        self.block(stmt.body)
        body_changes = self.env.maps[0]
        self.env = ChainMap({}, saved)
        if checked is not None and not positive:
            self.env[checked] = _CLEAN
        self.block(stmt.orelse)
        else_changes = self.env.maps[0]
        self.env = saved
        refuses = bool(stmt.body) and isinstance(stmt.body[-1], _REFUSALS)
        if checked is not None and not positive and refuses:
            saved.update(else_changes)  # the else path, with the name cleared, is the only one that goes on
            return
        for name, value in else_changes.items():
            saved[name] = value
        for name, value in body_changes.items():
            saved[name] = saved.get(name, _CLEAN) | value

    def allow_test(self, test: ast.expr) -> tuple[str | None, bool]:
        """(name, True for `in`) when `test` checks a name against a literal collection."""
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Name):
            right = test.comparators[0]
            literal = _literal(right) or (isinstance(right, ast.Name) and right.id in self.module.literals)
            if literal and isinstance(test.ops[0], (ast.In, ast.NotIn)):
                return test.left.id, isinstance(test.ops[0], ast.In)
        return None, False

    def bind(self, target: ast.AST, value: _Value, augment: bool = False) -> None:
        if isinstance(target, ast.Name):
            self.env[target.id] = (self.env.get(target.id, _CLEAN) | value) if augment else value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.bind(item.value if isinstance(item, ast.Starred) else item, value, augment)

    # -- expressions -----------------------------------------------------------------

    def eval(self, node: ast.AST | None) -> _Value:
        if node is None:
            return _CLEAN
        if isinstance(node, ast.Name):
            return self.env.get(node.id, _CLEAN)
        source = _header_source(node)
        if source is not None:
            return _Value(header=(getattr(node, "lineno", 0), source))
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, ast.Subscript):
            if isinstance(node.value, ast.Name) and node.value.id in self.module.literals:
                self.eval(node.slice)
                return _CLEAN  # a lookup in a literal dict: the value is the file's own
            value = self.eval(node.value) | _Value(header=self.eval(node.slice).header)
            if value.header and _header_source(node.value):
                value = _Value(header=(node.lineno, _header_label(node)), resolved=value.resolved)
            return value
        if isinstance(node, ast.Attribute):
            return self.eval(node.value)
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return _CLEAN
        value = _CLEAN
        for child in ast.iter_child_nodes(node):
            value = value | _Value(header=self.eval(child).header)
        return value

    def call(self, node: ast.Call) -> _Value:
        func = node.func
        name = _name(func)
        args = [self.eval(arg) for arg in node.args] + [self.eval(kw.value) for kw in node.keywords]
        receiver = self.eval(func.value) if isinstance(func, ast.Attribute) else _CLEAN
        callee = self.eval(func) if isinstance(func, (ast.Name, ast.Call, ast.Subscript)) else receiver
        # Calling or building a resolved value runs the class the header chose.
        if callee.resolved and callee.header:
            self.module.hits.append(_Hit(callee.header, callee.resolved, node.lineno))
        header = next((a.header for a in args if a.header), None) or receiver.header
        if name in _IMPORTERS and node.args:
            first = args[0]
            if first.header and not _constrained(node.args[0]):
                return _Value(header=first.header, resolved=node.lineno)
            return _Value(header=first.header)
        if name == "getattr" and len(node.args) >= 2:
            target, attr = args[0], args[1]
            on_module = target.resolved or (isinstance(node.args[0], ast.Name) and node.args[0].id in self.module.modules)
            if target.resolved:
                return _Value(header=target.header or attr.header, resolved=target.resolved)
            if attr.header and on_module:
                return _Value(header=attr.header, resolved=node.lineno)
            return _Value(header=attr.header)
        if isinstance(func, ast.Attribute) and func.attr == "get" and isinstance(func.value, ast.Name) \
                and func.value.id in self.module.literals:
            return _CLEAN  # PROVIDERS.get(name): the file's own value
        if isinstance(func, ast.Attribute) and func.attr == "get" and node.args and _header_source(func.value):
            return _Value(header=(node.lineno, _header_label(node)))
        if name in self.module.functions and isinstance(func, (ast.Name, ast.Attribute)):
            returned = self.invoke(self.module.functions[name], node, args)
            return _Value(header=returned.header or header, resolved=returned.resolved)
        if receiver.resolved:
            return _Value(header=receiver.header, resolved=receiver.resolved)
        return _Value(header=header)

    def invoke(self, function: ast.FunctionDef | ast.AsyncFunctionDef, node: ast.Call, args: list[_Value]) -> _Value:
        """What a function in this file returns, read with the values its arguments carry."""
        if self.depth >= _CALL_DEPTH:
            return _CLEAN
        params = [a.arg for a in function.args.posonlyargs + function.args.args]
        if params and params[0] in ("self", "cls") and isinstance(node.func, ast.Attribute):
            params = params[1:]
        carried = list(args[: len(node.args)][: len(params)])
        for kw in node.keywords:
            if kw.arg in params:
                while len(carried) < params.index(kw.arg) + 1:
                    carried.append(_CLEAN)
                carried[params.index(kw.arg)] = self.eval(kw.value)
        # Keyed by which arguments carry what, not by where they were read, so every call
        # site with the same pattern shares one reading; the caller's provenance is put back.
        pattern = tuple((v.header is not None, v.resolved is not None) for v in carried)
        key = (f"{function.name}:{function.lineno}", pattern)
        stored = self.module.summaries.get(key)
        if stored is None:
            count = self.module.counts.get(key[0], 0)
            if count >= _SUMMARIES_PER_FUNCTION:
                return _CLEAN
            self.module.counts[key[0]] = count + 1
            self.module.summaries[key] = (_CLEAN, frozenset())  # a recursive call reads as clean
            inner = _Function(self.module, self.depth + 1)
            inner.env = dict(zip(params, carried))
            inner.block(function.body)
            stored = (inner.returned, frozenset(v.header for v in carried if v.header))
            self.module.summaries[key] = stored
        summary, from_args = stored
        caller = next((v.header for v in carried if v.header), None)
        if summary.header in from_args and caller:
            return _Value(header=caller, resolved=summary.resolved)
        return summary


def _analyse(tree: ast.Module) -> list[_Hit]:
    module = _Module(tree)
    top = _Function(module, 0)
    top.block(tree.body)
    for function in module.functions.values():
        reader = _Function(module, 0)
        reader.block(function.body)
    return module.hits


def _finding(rel: str, hits: list[_Hit]) -> Finding:
    first = min(hits, key=lambda h: (h.called, h.resolved))
    line, header = first.header
    shown = f"the request header `{header}`" if header != "*" else "the request's headers"
    more = f" ({len(hits) - 1} more such call(s) in this file)" if len(hits) > 1 else ""
    return make_finding(
        RULE_ID, rel,
        f"line {line} reads {shown}, line {first.resolved} imports the module or class it names, and line "
        f"{first.called} calls it: a request header chooses which class the server imports and runs: "
        f"unauthenticated code execution (CVE-2026-142487, joinly below 0.5.4){more}",
        first.called,
    )


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report Python files where a request header picks the class the server imports and calls.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    import os

    findings: list[Finding] = []
    scanned: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            path = Path(dirpath) / filename
            rel_path = path.relative_to(project_root)
            if TEST_FILE_RE.search(rel_path.as_posix()):
                continue
            try:
                text = read_text_capped(path, SOURCE_MAX_BYTES, errors="replace")
            except OSError:
                continue
            if not (_HINT_RE.search(text) and _SINK_HINT_RE.search(text)):
                continue
            rel = str(rel_path)
            scanned.add(rel)
            try:
                tree = parse_python(text, path)
            except (SyntaxError, ValueError):
                continue
            hits: list[_Hit] = []
            with refusing_overflow(path):
                hits = walk_tree(_analyse, tree)
            if hits:
                findings.append(_finding(rel, hits))
    return findings, scanned
