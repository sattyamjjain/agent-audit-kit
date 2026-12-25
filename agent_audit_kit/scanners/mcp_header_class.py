"""AAK-MCP-HEADER-CLASS-001: a request header chooses the class a server imports and runs.

joinly before 0.5.4 (CVE-2026-142487, CWE-470) read a `joinly-settings` request header,
validated it into its Settings model, and passed the provider names in it to `_resolve`,
which split a dotted path with `rpartition(".")`, imported the module with
`importlib.import_module` and took the class with `getattr`; the server then built it with
the header's arguments. A caller who reached the port named `subprocess.Popen`. 0.5.4 refuses
dotted paths and builds the module name from a fixed package.

This module reads Python files by their syntax trees and follows values through them:

* a **header value** is read from a request's headers: `.headers` on `request`, `req`, `conn`,
  `websocket`, `ws` or `self.request`, on a call whose name speaks of a request
  (`get_http_request()`, `_current_http_request.get()`), or `scope["headers"]`;
* it is carried by assignment (unpacking included), by an item stored into a container
  (`base[key] = value`; under a literal key, or in a dict literal, it is read back under that
  key alone, `_KEYS_PER_CONTAINER` keys a local container), by any expression built from it (`json.loads`,
  `Model.model_validate`, a dict field, `.get`, `.rpartition`, an f-string), by a `for` or
  `with` target, past a `try` whose handler resets it, and through functions: both what they
  return and what they do with an argument that carries one;
* it **resolves** a name at `importlib.import_module`, `__import__`, `pydoc.locate` or
  `importlib.util.find_spec` given one, and at `getattr(module, name)` given one as the name on
  a module the file imported or resolved (an attribute of a resolved module resolves too);
* the rule fires where a resolved value is called or instantiated.

**Across files.** joinly reads the header in `server.py`, `settings.py` keeps the settings
in a ContextVar, `SessionContainer.__init__` reads them back into `self._settings`, and
`container.py` resolves the class, so the rule is a project pass. Its roots are the files
that read a request's headers. A call into a function or class a file imports from the
project (`from module import name`, `module.name(...)`, a relative import) is read in that
function's own file, with that file's allow-lists and literals, at most `_HOPS` files away
along one chain of calls; a name is followed through re-exports (an `__init__.py`'s
`from .container import resolve`), `_REEXPORTS` of them. An import resolves to a project file
by its path (see `_Project.target`), never into `.venv` or another skipped directory. The
roots, the files they import and the files those import (`_HOPS` levels, following the
imported names a file calls or subscripts) are parsed first, each once, since a walk never
parses; nothing else is read.

Values also cross files through state, in cells keyed by where they are defined: what a
method stores on `self` is read back by the methods of that class in that file, and a value
put in a module-level name (`CURRENT.set(value)` on a ContextVar, `global NAME`,
`NAME[key] = value`) is read back wherever that name, `.get()` on it, or a function returning
it is read; two modules' `_CURRENT` are two cells. State is flow-insensitive: a cell holds a
header if any write anywhere puts one there, whatever order the calls run in, which can
report a resolver that only ever runs before the write. When a pass first puts a header into
a cell, the project is read again with every parsed file as a root, at most `_PASSES` passes,
and a chain that starts from a cell crosses its own `_HOPS` files.

It stands down when the name is checked first: a membership test against a literal
collection, or a name bound to one at module level, that refuses (`raise` or `return`) when
the name is not in it, or that guards the import; a lookup in a literal dict (`PROVIDERS[name]`,
`PROVIDERS.get(name)`), whose values are the file's own; and a module name built with a
literal package prefix (`f"myapp.plugins.{name}"`, or `f"{base}.{name}"` with `base` a literal
the caller passed), which keeps the import inside that package. A check in the resolver's
file counts as one there.

Each function is read once per pattern of carried arguments and count of files crossed, at
most `_SUMMARIES_PER_FUNCTION` patterns a pass, and to a call depth of `_CALL_DEPTH`; a loop
body is read once, so a value that reaches an earlier line only on the loop's next turn is not
followed.
"""

from __future__ import annotations

import ast
import os
import re
from collections import ChainMap
from collections.abc import MutableMapping
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath

from agent_audit_kit.models import Finding

from ._helpers import SOURCE_MAX_BYTES, kept_dirs, make_finding, parse_python, read_text_capped, refusing_overflow, walk_nodes, walk_tree
from ._http_routes import TEST_FILE_RE

RULE_ID = "AAK-MCP-HEADER-CLASS-001"
# `request.headers`, `request\n    .headers`, `scope["headers"]`: a file that reads a request's
# headers spells one of these, whatever else it says about headers.
_HINT_RE = re.compile(r"\.[\s\\]*headers\b|[\"']headers[\"']")
_SINK_HINT_RE = re.compile(r"\bimport_module\b|__import__|\blocate\b|\bfind_spec\b|\bgetattr\b")
_REQUEST_NAMES = frozenset({"request", "req", "conn", "connection", "websocket", "ws"})
_IMPORTERS = frozenset({"import_module", "__import__", "locate", "find_spec"})
_REFUSALS = (ast.Raise, ast.Return, ast.Continue, ast.Break)
_SUMMARIES_PER_FUNCTION = 16
_CALL_DEPTH = 6
#: Files a chain of calls may cross from the file that read the header.
_HOPS = 2
#: Reads of the whole project; a pass after the first runs only when state took a header.
_PASSES = 3
#: Re-exports (`from .container import resolve` in an `__init__.py`) followed past the
#: importing file's own import to find where a name is defined.
_REEXPORTS = 4
#: Literal keys read apart in one local container (`settings["provider"]`); a store under any
#: further key counts for the whole container.
_KEYS_PER_CONTAINER = 16


@dataclass(frozen=True)
class _Value:
    """What an expression holds: a header value (`header`: the file, line and name it was read
    at), whether it is a resolved module or class (`resolved`: the file and line of the
    import), whether a header-built string has a literal package prefix (`prefixed`), and
    whether a value is a string literal of the code's own (`fixed`)."""

    header: tuple[str, int, str] | None = None
    resolved: tuple[str, int] | None = None
    prefixed: bool = False
    fixed: bool = False

    def __or__(self, other: _Value) -> _Value:
        header = self.header or other.header
        prefixed = bool(header) and all(v.prefixed for v in (self, other) if v.header)
        fixed = self.fixed and other.fixed and not header
        return _Value(header, self.resolved or other.resolved, prefixed, fixed)


_CLEAN = _Value()
_FIXED = _Value(fixed=True)


@dataclass(frozen=True)
class _Hit:
    header: tuple[str, int, str]
    resolved: tuple[str, int]
    called: tuple[str, int]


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


def _root(node: ast.AST) -> str | None:
    """`a` for `a`, `a.b.c`, `a.b()` and `a[0].b`: the name an expression starts from."""
    while isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else None


class _Module:
    """A file: its functions, classes, imports, module-level names and literal collections."""

    def __init__(self, rel: str, path: Path, tree: ast.Module) -> None:
        self.rel = rel
        self.path = path
        self.tree = tree
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.every_function: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        self.top_functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.classes: dict[str, ast.ClassDef] = {}
        self.top_classes: dict[str, ast.ClassDef] = {}
        self.methods: dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.owner: dict[int, str] = {}
        self.modules: set[str] = set()
        # local name -> (dotted module, level, imported name or None for `import a.b`)
        self.imports: dict[str, tuple[str, int, str | None]] = {}
        self.literals: set[str] = set()
        self.strings: set[str] = set()
        self.assigned: set[str] = set()
        self.used: set[str] = set()
        self.sinks = False
        for node in walk_nodes(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, node)
                self.every_function.append(node)
            elif isinstance(node, ast.ClassDef):
                self.classes.setdefault(node.name, node)
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.owner[id(item)] = node.name
                        self.methods.setdefault((node.name, item.name), item)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    self.modules.add(local)
                    self.imports.setdefault(local, (alias.name if alias.asname else local, 0, None))
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name != "*":
                        local = alias.asname or alias.name
                        self.modules.add(local)
                        self.imports.setdefault(local, (node.module or "", node.level, alias.name))
            elif isinstance(node, ast.Global):
                self.assigned.update(node.names)
            elif isinstance(node, ast.Call):
                root = _root(node.func)
                if root:
                    self.used.add(root)
            elif isinstance(node, ast.Subscript):
                root = _root(node.value)
                if root:
                    self.used.add(root)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.top_functions.setdefault(node.name, node)
            elif isinstance(node, ast.ClassDef):
                self.top_classes.setdefault(node.name, node)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [t.id for t in targets if isinstance(t, ast.Name)]
                self.assigned.update(names)
                if _literal(node.value):
                    self.literals.update(names)
                elif _string(node.value) is not None:
                    self.strings.update(names)
        self.summaries: dict[tuple, tuple[_Value, frozenset, tuple | None]] = {}
        self.counts: dict[tuple, int] = {}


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


def _key(node: ast.AST) -> str | None:
    """`'provider'` for the literal key in `settings["provider"]`, else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int)) and not isinstance(node.value, bool):
        return repr(node.value)
    return None


def _slot(name: str, key: str) -> str:
    """Where a local container's item under a literal key is kept beside its other names."""
    return f"{name}[{key}]"


def _parameters(function: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, _Value]:
    """Every parameter, unset: a parameter is the function's own name, never the module
    state or literal a module-level name of the same spelling holds."""
    args = function.args
    names = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
    names += [a.arg for a in (args.vararg, args.kwarg) if a is not None]
    return dict.fromkeys(names, _CLEAN)


def _concat_parts(node: ast.AST) -> list[ast.AST] | None:
    """The pieces of an f-string or a `+` chain, in order, or None for anything else."""
    if isinstance(node, ast.JoinedStr):
        return list(node.values)
    if not (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)):
        return None
    parts: list[ast.AST] = []
    while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        parts.append(node.right)
        node = node.left
    parts.append(node)
    parts.reverse()
    return parts


class _Project:
    """The Python files under the root, parsed on first need, before any is read; the state
    that carries values between them; and every call where a header-chosen class runs."""

    def __init__(self, root: Path, files: dict[str, Path]) -> None:
        self.root = root
        self.files = files
        self.modules: dict[str, _Module | None] = {}
        self.parsing = True
        self.cells: dict[tuple, _Value] = {}
        self.changed = False
        self.hits: list[_Hit] = []
        self._targets: dict[tuple, str | None] = {}
        self._tops: dict[str, PurePosixPath] = {}
        self._definitions: dict[tuple, tuple | None] = {}

    def load(self, rel: str) -> _Module | None:
        """The parsed file at `rel`, parsing it now when the project is still being parsed."""
        if rel in self.modules or not self.parsing:
            return self.modules.get(rel)
        self.modules[rel] = None
        path = self.files[rel]
        try:
            text = read_text_capped(path, SOURCE_MAX_BYTES, errors="replace")
            tree = parse_python(text, path)
        except (OSError, SyntaxError, ValueError):
            return None
        module = _Module(rel, path, tree)
        module.sinks = bool(_SINK_HINT_RE.search(text))
        self.modules[rel] = module
        return module

    def _file(self, parts: list[str]) -> str | None:
        if not parts or any(not p for p in parts):
            return None
        stem = "/".join(parts)
        for candidate in (stem + ".py", stem + "/__init__.py"):
            if candidate in self.files:
                return candidate
        return None

    def target(self, importer: str, dotted: str, level: int) -> str | None:
        """The project file a module name imported from `importer` names, or None.

        A relative import counts up from the importer's package. An absolute one is tried
        against the importer's own directory (a script's), the directory above its top
        package (the first directory up without an `__init__.py`), the directory above its
        own (a namespace package), and the project root, in that order."""
        here = PurePosixPath(importer).parent
        key = (str(here), dotted, level)
        if key in self._targets:
            return self._targets[key]
        found: str | None = None
        names = dotted.split(".") if dotted else []
        if level:
            base = list(here.parts) if str(here) != "." else []
            if level - 1 <= len(base):
                found = self._file(base[: len(base) - (level - 1)] + names)
        elif names:
            top = self._top(here)
            seen: list[str] = []
            for anc in (here, top, here.parent, PurePosixPath(".")):
                prefix = [] if str(anc) == "." else list(anc.parts)
                if str(anc) in seen:
                    continue
                seen.append(str(anc))
                found = self._file(prefix + names)
                if found:
                    break
        self._targets[key] = found
        return found

    def _top(self, here: PurePosixPath) -> PurePosixPath:
        """The first directory up from `here`, itself included, with no `__init__.py`: where a
        package's top sits, once per directory."""
        key = str(here)
        if key not in self._tops:
            top = here
            while str(top) != "." and f"{top}/__init__.py" in self.files:
                top = top.parent
            self._tops[key] = top
        return self._tops[key]

    def definition(self, rel: str, name: str, steps: int = 0) -> tuple | None:
        """Where `name`, as `rel` binds it, is defined in the project: (`function`, module,
        def), (`class`, module, class), (`var`, module, name) or (`module`, module)."""
        key = (rel, name)
        memo = not self.parsing and steps == 0
        if memo and key in self._definitions:
            return self._definitions[key]
        found = self._definition(rel, name, steps)
        if memo:
            self._definitions[key] = found
        return found

    def _definition(self, rel: str, name: str, steps: int) -> tuple | None:
        module = self.load(rel)
        if module is None:
            return None
        if name in module.top_functions:
            return ("function", module, module.top_functions[name])
        if name in module.top_classes:
            return ("class", module, module.top_classes[name])
        if name in module.assigned and name not in module.imports:
            return ("var", module, name)
        ref = module.imports.get(name)
        if ref is None or steps > _REEXPORTS:
            return None
        dotted, level, imported = ref
        if imported is None:
            target = self.target(rel, dotted, 0)
            other = self.load(target) if target else None
            return ("module", other) if other else None
        target = self.target(rel, dotted, level)
        if target is not None:
            found = self.definition(target, imported, steps + 1)
            if found is not None:
                return found
        sub = self.target(rel, f"{dotted}.{imported}" if dotted else imported, level)
        other = self.load(sub) if sub else None
        return ("module", other) if other else None

    def parse_closure(self, roots: list[str]) -> None:
        """Parse the roots, the files they import, and the files those import (`_HOPS`
        levels), following only the imported names a file calls or subscripts."""
        level = [rel for rel in roots if self.load(rel) is not None]
        seen = set(level)
        for _ in range(_HOPS):
            following: list[str] = []
            for rel in level:
                module = self.modules[rel]
                assert module is not None
                for local in sorted(module.used & set(module.imports)):
                    found = self.definition(rel, local)
                    if found is not None and found[1].rel not in seen:
                        seen.add(found[1].rel)
                        following.append(found[1].rel)
            level = following
        self.parsing = False

    def write(self, key: tuple, value: _Value) -> None:
        """Put a header or a resolved class into state, noting the first time a key holds one."""
        if not (value.header or value.resolved):
            return
        old = self.cells.get(key, _CLEAN)
        new = _Value(old.header or value.header, old.resolved or value.resolved)
        if new != old:
            self.cells[key] = new
            self.changed = True


class _Function:
    """One reading of a function's body with given argument values."""

    def __init__(self, project: _Project, module: _Module, depth: int, hops: int,
                 function: ast.FunctionDef | ast.AsyncFunctionDef | None = None) -> None:
        self.project = project
        self.module = module
        self.depth = depth
        self.hops = hops
        self.env: MutableMapping[str, _Value] = {}
        self.returned = _CLEAN
        self.globals: set[str] = set()
        self.cls: str | None = None
        self.self_name: str | None = None
        # The literal keys stored into each local container, in first-store order.
        self.keys: dict[str, list[str]] = {}
        if function is not None and id(function) in module.owner:
            positional = function.args.posonlyargs + function.args.args
            static = any(_name(d) == "staticmethod" for d in function.decorator_list)
            if positional and not static:
                self.cls = module.owner[id(function)]
                self.self_name = positional[0].arg

    # -- statements ------------------------------------------------------------------

    def block(self, stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            self.statement(stmt)

    def statement(self, stmt: ast.stmt) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(stmt, ast.Global):
            self.globals.update(stmt.names)
            return
        if isinstance(stmt, ast.If):
            self.if_(stmt)
            return
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Dict) and len(stmt.targets) == 1 \
                and isinstance(stmt.targets[0], ast.Name) and self.cell(stmt.targets[0]) is None \
                and stmt.targets[0].id not in self.globals:
            self.bind_dict(stmt.targets[0].id, stmt.value)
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
            self.try_(stmt)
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

    def try_(self, stmt: ast.stmt) -> None:
        """A handler is another way on from the body, not the next step after it: joinly sets
        `header = None` in an `except` beside the line that read it, and the header still
        reaches the code below. Each handler writes into a layer of its own, as an `if` branch
        does, and what it changes joins what the body left."""
        self.block(stmt.body)  # type: ignore[attr-defined]
        self.block(stmt.orelse)  # type: ignore[attr-defined]
        saved = self.env
        changes = []
        for handler in stmt.handlers:  # type: ignore[attr-defined]
            self.env = ChainMap({}, saved)
            self.block(handler.body)
            changes.append(self.env.maps[0])
        self.env = saved
        for changed in changes:
            for name, value in changed.items():
                saved[name] = saved.get(name, _CLEAN) | value
        self.block(stmt.finalbody)  # type: ignore[attr-defined]

    def allow_test(self, test: ast.expr) -> tuple[str | None, bool]:
        """(name, True for `in`) when `test` checks a name against a literal collection."""
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Name):
            right = test.comparators[0]
            literal = _literal(right) or (isinstance(right, ast.Name) and self.literal(right.id))
            if literal and isinstance(test.ops[0], (ast.In, ast.NotIn)):
                return test.left.id, isinstance(test.ops[0], ast.In)
        return None, False

    def literal(self, name: str) -> bool:
        """A module-level literal collection that no code has put a header into."""
        return (name in self.module.literals and name not in self.env
                and ("mod", self.module.rel, name) not in self.project.cells)

    def bind(self, target: ast.AST, value: _Value, augment: bool = False) -> None:
        if isinstance(target, ast.Name):
            if target.id in self.globals:
                self.project.write(("mod", self.module.rel, target.id), value)
                return
            self.env[target.id] = (self.env.get(target.id, _CLEAN) | value) if augment else value
            if not augment:
                for stored in self.keys.get(target.id, ()):
                    self.env[_slot(target.id, stored)] = _CLEAN  # a new container holds none of them
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.bind(item.value if isinstance(item, ast.Starred) else item, value, augment)
        elif isinstance(target, ast.Attribute):
            key = self.cell(target)
            if key is not None:
                self.project.write(key, value)
        elif isinstance(target, ast.Subscript):
            container_name = target.value.id if isinstance(target.value, ast.Name) else None
            literal_key = _key(target.slice)
            if container_name is not None and literal_key is not None and self.cell(target.value) is None:
                keys = self.keys.setdefault(container_name, [])
                if literal_key in keys or len(keys) < _KEYS_PER_CONTAINER:
                    # An item under a literal key is read back under that key, not under the
                    # container's other keys.
                    if literal_key not in keys:
                        keys.append(literal_key)
                    self.env[_slot(container_name, literal_key)] = value
                    return
            # An item stored into a container: the container now holds the value (and the key).
            carried = value | _Value(header=self.eval(target.slice).header)
            container: ast.AST = target.value
            while isinstance(container, ast.Subscript):
                container = container.value
            key = self.cell(container)
            if key is not None:
                self.project.write(key, carried)
            elif isinstance(container, ast.Name):
                self.env[container.id] = self.env.get(container.id, _CLEAN) | carried

    def bind_dict(self, name: str, node: ast.Dict) -> None:
        """`name = {"plugin": ..., "caller": ...}`: each item under a literal key is kept apart,
        as a store under that key would be."""
        keys = self.keys.setdefault(name, [])
        items: dict[str, _Value] = {}
        unkeyed = _CLEAN
        for key_node, value_node in zip(node.keys, node.values):
            value = self.eval(value_node)
            literal_key = _key(key_node) if key_node is not None else None
            if literal_key is not None and (literal_key in keys or len(keys) < _KEYS_PER_CONTAINER):
                if literal_key not in keys:
                    keys.append(literal_key)
                items[literal_key] = value
            else:
                unkeyed = unkeyed | value | _Value(header=self.eval(key_node).header)
        self.env[name] = unkeyed
        for held in keys:
            self.env[_slot(name, held)] = items.get(held, _CLEAN)

    def cell(self, node: ast.AST) -> tuple | None:
        """The state a name or `self` attribute stands for: a module-level name of this file
        (or one imported from another), or an attribute of this method's class."""
        if isinstance(node, ast.Name):
            name = node.id
            if name in self.env and name not in self.globals:
                return None
            if name in self.module.assigned and name not in self.module.imports:
                return ("mod", self.module.rel, name)
            if name in self.module.imports:
                found = self.project.definition(self.module.rel, name)
                if found is not None and found[0] == "var":
                    return ("mod", found[1].rel, found[2])
            return None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and self.cls \
                and node.value.id == self.self_name:
            return ("attr", self.module.rel, self.cls, node.attr)
        return None

    # -- expressions -----------------------------------------------------------------

    def eval(self, node: ast.AST | None) -> _Value:
        if node is None:
            return _CLEAN
        if isinstance(node, ast.Name):
            if node.id in self.env and node.id not in self.globals:
                value = self.env[node.id]
                for held in self.keys.get(node.id, ()):
                    value = value | self.env.get(_slot(node.id, held), _CLEAN)
                return value
            key = self.cell(node)
            stored = self.project.cells.get(key) if key is not None else None
            if stored is not None:
                return stored
            return _FIXED if node.id in self.module.strings else _CLEAN
        if isinstance(node, ast.Constant):
            return _FIXED if isinstance(node.value, str) else _CLEAN
        source = _header_source(node)
        if source is not None:
            return _Value(header=(self.module.rel, getattr(node, "lineno", 0), source))
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, ast.Subscript):
            keyed = self.keyed(node.value, node.slice)
            if keyed is not None:
                return keyed
            if isinstance(node.value, ast.Name) and self.literal(node.value.id):
                self.eval(node.slice)
                return _CLEAN  # a lookup in a literal dict: the value is the file's own
            value = self.eval(node.value) | _Value(header=self.eval(node.slice).header)
            if value.header and _header_source(node.value):
                value = _Value(header=(self.module.rel, node.lineno, _header_label(node)), resolved=value.resolved)
            return replace(value, prefixed=False, fixed=False)
        if isinstance(node, ast.Attribute):
            value = self.eval(node.value)
            key = self.cell(node)
            stored = self.project.cells.get(key) if key is not None else None
            value = value | stored if stored is not None else value
            return replace(value, prefixed=False, fixed=False)
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return _CLEAN
        parts = _concat_parts(node)
        if parts is not None:
            return self.concat(parts)
        value = _CLEAN
        for child in ast.iter_child_nodes(node):
            value = value | _Value(header=self.eval(child).header)
        return value

    def keyed(self, container: ast.AST, key_node: ast.AST) -> _Value | None:
        """An item read under a literal key of a local container that has items stored under
        literal keys: that item, with what the container held before any was stored."""
        key = _key(key_node)
        if not isinstance(container, ast.Name) or key is None or container.id not in self.keys:
            return None
        if container.id not in self.env or container.id in self.globals:
            return None
        value = self.env.get(_slot(container.id, key), _CLEAN) | self.env[container.id]
        return replace(value, prefixed=False, fixed=False)

    def concat(self, parts: list[ast.AST]) -> _Value:
        """A string built from pieces carries any header in them. It is `prefixed` when its
        leading literal text, before the first piece that is not the code's own, holds a dot:
        the module it names stays inside that package."""
        header = None
        leading = True
        dotted = False
        for part in parts:
            text = _string(part)
            if text is not None:
                dotted = dotted or (leading and "." in text)
                continue
            if isinstance(part, ast.FormattedValue):
                value = self.eval(part.value)
                if part.format_spec is not None:
                    value = value | self.eval(part.format_spec)
            else:
                value = self.eval(part)
            header = header or value.header
            leading = leading and value.fixed
        if header:
            return _Value(header=header, prefixed=dotted)
        return _FIXED if leading else _CLEAN

    def call(self, node: ast.Call) -> _Value:
        func = node.func
        name = _name(func)
        rel = self.module.rel
        args = [self.eval(arg) for arg in node.args] + [self.eval(kw.value) for kw in node.keywords]
        receiver = self.eval(func.value) if isinstance(func, ast.Attribute) else _CLEAN
        callee = self.eval(func) if isinstance(func, (ast.Name, ast.Call, ast.Subscript)) else receiver
        # Calling or building a resolved value runs the class the header chose.
        if callee.resolved and callee.header:
            self.project.hits.append(_Hit(callee.header, callee.resolved, (rel, node.lineno)))
        header = next((a.header for a in args if a.header), None) or receiver.header
        if name in _IMPORTERS and node.args:
            first = args[0]
            if first.header and not first.prefixed:
                return _Value(header=first.header, resolved=(rel, node.lineno))
            return _Value(header=first.header)
        if name == "getattr" and len(node.args) >= 2:
            target, attr = args[0], args[1]
            on_module = target.resolved or (isinstance(node.args[0], ast.Name) and node.args[0].id in self.module.modules)
            if target.resolved:
                return _Value(header=target.header or attr.header, resolved=target.resolved)
            if attr.header and on_module:
                return _Value(header=attr.header, resolved=(rel, node.lineno))
            return _Value(header=attr.header)
        if isinstance(func, ast.Attribute) and func.attr == "set" and len(node.args) == 1 and not node.keywords:
            key = self.cell(func.value)  # CURRENT.set(value) on a module-level ContextVar
            if key is not None:
                self.project.write(key, args[0])
        if isinstance(func, ast.Attribute) and func.attr == "get" and node.args:
            keyed = self.keyed(func.value, node.args[0])
            if keyed is not None:  # settings.get("provider", default)
                return keyed | (args[1] if len(node.args) > 1 else _CLEAN)
        if isinstance(func, ast.Attribute) and func.attr == "get" and isinstance(func.value, ast.Name) \
                and self.literal(func.value.id):
            return _CLEAN  # PROVIDERS.get(name): the file's own value
        if isinstance(func, ast.Attribute) and func.attr == "get" and node.args and _header_source(func.value):
            return _Value(header=(rel, node.lineno, _header_label(node)))
        target_def = self.callee(func)
        if target_def is not None:
            module, function, bound = target_def
            returned = self.invoke(module, function, node, args, bound)
            return _Value(header=returned.header or header, resolved=returned.resolved, prefixed=returned.prefixed)
        if receiver.resolved:
            return _Value(header=receiver.header, resolved=receiver.resolved)
        return _Value(header=header)

    def callee(self, func: ast.expr) -> tuple[_Module, ast.FunctionDef | ast.AsyncFunctionDef, bool] | None:
        """The function a call runs, as (its file, its definition, whether its first parameter
        is bound and takes no argument):
        a function or class of this file, a method of this class on `self`, or a function or
        class imported from the project, by name or through its module."""
        module = self.module
        if isinstance(func, ast.Attribute):
            base = func.value
            if isinstance(base, ast.Name) and base.id not in self.env and base.id in module.imports:
                found = self.project.definition(module.rel, base.id)
                if found is not None and found[0] == "module":
                    return self.defined(found[1], func.attr)
            if isinstance(base, ast.Name) and self.cls and base.id == self.self_name:
                method = module.methods.get((self.cls, func.attr))
                if method is not None:
                    return module, method, True
            function = module.functions.get(func.attr)
            if function is not None:
                first = (function.args.posonlyargs + function.args.args)[:1]
                return module, function, bool(first) and first[0].arg in ("self", "cls")
            return None
        if not isinstance(func, ast.Name):
            return None
        if func.id in module.functions:
            return module, module.functions[func.id], False
        if func.id in module.classes:
            init = module.methods.get((func.id, "__init__"))
            return (module, init, True) if init is not None else None
        if func.id in module.imports and func.id not in self.env:
            found = self.project.definition(module.rel, func.id)
            if found is not None and found[0] in ("function", "class"):
                return self.defined(found[1], found[2].name)
        return None

    @staticmethod
    def defined(module: _Module, name: str) -> tuple[_Module, ast.FunctionDef | ast.AsyncFunctionDef, bool] | None:
        if name in module.top_functions:
            return module, module.top_functions[name], False
        if name in module.top_classes:
            init = module.methods.get((name, "__init__"))
            return (module, init, True) if init is not None else None
        return None

    def invoke(self, module: _Module, function: ast.FunctionDef | ast.AsyncFunctionDef, node: ast.Call,
               args: list[_Value], bound: bool) -> _Value:
        """What a function returns, read in its own file with the values its arguments carry."""
        hops = self.hops + (1 if module is not self.module else 0)
        if self.depth >= _CALL_DEPTH or hops > _HOPS:
            return _CLEAN
        params = [a.arg for a in function.args.posonlyargs + function.args.args]
        if bound:
            params = params[1:]
        named = params + [a.arg for a in function.args.kwonlyargs]
        carried: list[_Value] = list(args[: len(node.args)][: len(params)])
        # The keywords' values were read with the call's arguments: reading them again here
        # read `f(a=f(a=...))` twice a level, 2**depth times in all.
        for kw, value in zip(node.keywords, args[len(node.args):]):
            if kw.arg in named:
                index = named.index(kw.arg)
                while len(carried) < index + 1:
                    carried.append(_CLEAN)
                carried[index] = value
        # Keyed by which arguments carry what, not by where they were read, so every call
        # site with the same pattern shares one reading; the caller's provenance is put back.
        pattern = tuple((v.header is not None, v.resolved is not None, v.prefixed, v.fixed) for v in carried)
        site = (function.lineno, function.col_offset, function.name)
        key = (site, pattern, hops)
        caller = next((v.header for v in carried if v.header), None)
        stored = module.summaries.get(key)
        if stored is None:
            count = module.counts.get(site, 0)
            if count >= _SUMMARIES_PER_FUNCTION:
                return _CLEAN
            module.counts[site] = count + 1
            module.summaries[key] = (_CLEAN, frozenset(), None)  # a recursive call reads as clean
            start = len(self.project.hits)
            inner = _Function(self.project, module, self.depth + 1, hops, function)
            inner.env = {**_parameters(function), **dict(zip(named, carried))}
            inner.block(function.body)
            from_args = frozenset(v.header for v in carried if v.header)
            # A call in the function that runs a class an argument chose is the caller's too.
            arg_hit = next(((h.resolved, h.called) for h in self.project.hits[start:] if h.header in from_args), None)
            stored = (inner.returned, from_args, arg_hit)
            module.summaries[key] = stored
        else:
            _summary, from_args, arg_hit = stored
            if arg_hit is not None and caller is not None and caller not in from_args:
                self.project.hits.append(_Hit(caller, *arg_hit))
        summary, from_args, _hit = stored
        if summary.header in from_args and caller:
            return replace(summary, header=caller)
        return summary


def _analyse(project: _Project, module: _Module) -> None:
    top = _Function(project, module, 0, 0)
    top.block(module.tree.body)
    for function in module.every_function:
        reader = _Function(project, module, 0, 0, function)
        reader.env = _parameters(function)
        reader.block(function.body)


def _at(loc: tuple[str, int], rel: str) -> str:
    return f"line {loc[1]}" if loc[0] == rel else f"`{loc[0]}` line {loc[1]}"


def _finding(rel: str, shown_rel: str, hits: list[_Hit], native: dict[str, str]) -> Finding:
    first = min(hits, key=lambda h: (h.called[0] != rel, h.resolved[0] != rel, h.called, h.resolved, h.header))
    _file, line, header = first.header
    shown = f"the request header `{header}`" if header != "*" else "the request's headers"
    if len(hits) > 1:
        where = " in this file" if all(h.called[0] == rel and h.resolved[0] == rel for h in hits) else ""
        more = f" ({len(hits) - 1} more such call(s){where})"
    else:
        more = ""
    related = []
    for loc, what in ((first.resolved, "imports the module or class a request header names"),
                      (first.called, "calls the class a request header chose")):
        if loc[0] != rel:
            related.append({"file_path": native.get(loc[0], loc[0]), "line_number": loc[1], "message": what})
    return make_finding(
        RULE_ID, shown_rel,
        f"line {line} reads {shown}, {_at(first.resolved, rel)} imports the module or class it names, and "
        f"{_at(first.called, rel)} calls it: a request header chooses which class the server imports and runs: "
        f"unauthenticated code execution (CVE-2026-142487, joinly below 0.5.4){more}",
        first.called[1] if first.called[0] == rel else line,
        related_locations=related,
    )


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report Python files where a request header picks the class the server imports and calls.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    files: dict[str, Path] = {}
    native: dict[str, str] = {}
    roots: list[str] = []
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            path = Path(dirpath) / filename
            rel_path = path.relative_to(project_root)
            rel = rel_path.as_posix()
            if TEST_FILE_RE.search(rel):
                continue
            try:
                text = read_text_capped(path, SOURCE_MAX_BYTES, errors="replace")
            except OSError:
                continue
            files[rel] = path
            native[rel] = rel_path.as_posix()
            if _HINT_RE.search(text):
                roots.append(rel)
    if not roots:
        return [], set()
    project = _Project(project_root, files)
    project.parse_closure(roots)
    parsed = sorted(rel for rel, module in project.modules.items() if module is not None)
    scanned = {native[rel] for rel in project.modules}
    if not any(getattr(project.modules[rel], "sinks", False) for rel in parsed):
        return [], scanned
    refused: set[str] = set()
    for turn in range(_PASSES):
        project.changed = False
        for rel in parsed:
            module = project.modules[rel]
            assert module is not None
            module.summaries.clear()
            module.counts.clear()
        for rel in (roots if turn == 0 else parsed):
            module = project.modules.get(rel)
            if module is None or rel in refused:
                continue
            start = len(project.hits)
            done = False
            with refusing_overflow(module.path):
                walk_tree(_analyse, project, module)
                done = True
            if not done:
                refused.add(rel)
                del project.hits[start:]
        if not project.changed:
            break
    by_file: dict[str, list[_Hit]] = {}
    for hit in dict.fromkeys(project.hits):
        by_file.setdefault(hit.header[0], []).append(hit)
    findings = [_finding(rel, native.get(rel, rel), by_file[rel], native) for rel in sorted(by_file)]
    return findings, scanned
