"""The syntax-tree walk behind the two registry tests.

`tests/test_envvars_registry.py` asks it for every read of the process
environment, `tests/test_config_keys.py` for every read of a loaded
`.agent-audit-kit.yml`. Both questions have the same shape: find the reads of
one kind of mapping, and work out the key each one reads. Only what counts as
the mapping differs (`ENVIRON` and `CONFIG` below).

A read is `M.get(K)` (and `setdefault`), `M[K]`, `K in M`, or a call of a
helper that passes one of its parameters on as K (`surfaces._env(env, name)`,
`check_file._config_list(cli, config, key)`), in any module that imports or
defines it. Iterating M, or its `items()`, `keys()` or `values()`, is a read
with no key. K is worked out as:

- a string literal;
- a module constant, this module's or one it imports by name or through a module
  alias (`settings.ENV_DISABLE`);
- a loop or comprehension variable over a tuple, list or set of those, a module
  tuple constant, or a starred mix (`(*_HOME_ENV, *_NETWORK_ENV)`);
- a local holding one of those, `.upper()`/`.lower()`/`.strip()`/`.casefold()`
  of one, or the default of a lookup in another mapping
  (`entry.get("api_key_env", "LINEAR_API_KEY")`), which marks the read as one a
  config chooses the name of;
- a parameter, which makes the function a helper; its own read is then left out
  and each call of it is a read.

Anything else is a read whose key is not known, which the tests require to be
explained. Writes, `pop` and handing the mapping on (`dict(os.environ)` for a
child process) are not reads.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

__all__ = ["CONFIG", "ENVIRON", "MappingKind", "Site", "Walker", "module_name", "package_sources"]

_CASE_METHODS = frozenset({"upper", "lower", "strip", "casefold"})
_WHOLE_METHODS = frozenset({"items", "keys", "values"})


@dataclass(frozen=True)
class Site:
    """One read: where, the keys it reads, whether all are known, whether a config picks them."""

    module: str
    function: str
    line: int
    names: frozenset[str]
    resolved: bool
    configurable: bool = False


@dataclass
class _Resolved:
    names: set[str] = field(default_factory=set)
    known: bool = True
    configurable: bool = False
    param: int | None = None

    def merge(self, other: _Resolved) -> None:
        self.names |= other.names
        self.known = self.known and other.known
        self.configurable = self.configurable or other.configurable
        if other.param is not None:
            self.param = other.param


def _unknown() -> _Resolved:
    return _Resolved(known=False)


@dataclass(frozen=True)
class MappingKind:
    """What counts as the mapping whose reads are collected.

    Attributes:
        read_methods: Method names that read one key.
        getenv: Whether `os.getenv(K)` is a read.
        is_base: Is this expression the mapping itself (`os.environ`, `_load_config(...)`)?
        is_alias_param: Does this parameter of a function in this module stand for it?
        aliases_in: Should a local assigned this value stand for it?
    """

    read_methods: frozenset[str]
    getenv: bool
    is_base: Callable[[_Scope, ast.AST], bool]
    is_alias_param: Callable[[str, ast.arg], bool]
    aliases_in: Callable[[_Scope, ast.AST], bool]


def module_name(path: Path, root: Path) -> str:
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def package_sources(root: Path) -> dict[str, str]:
    """`{dotted module name: source}` for every module under `root/agent_audit_kit`."""
    return {
        module_name(path, root): path.read_text(encoding="utf-8")
        for path in sorted((root / "agent_audit_kit").rglob("*.py"))
    }


class _Module:
    """A parsed module: its constants and what its imported names point at."""

    def __init__(self, name: str, tree: ast.Module, is_package: bool) -> None:
        self.name = name
        self.tree = tree
        self.constants: dict[str, object] = {}
        self.imports: dict[str, tuple[str, str | None]] = {}
        self.os_aliases: set[str] = set()
        self.environ_names: set[str] = set()
        self.getenv_names: set[str] = set()
        self.functions = {
            node.name: node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        package = name if is_package else name.rpartition(".")[0]
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "os":
                        self.os_aliases.add(alias.asname or "os")
                    if alias.asname:
                        self.imports[alias.asname] = (alias.name, None)
                    else:
                        self.imports[alias.name.split(".")[0]] = (alias.name.split(".")[0], None)
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    parts = package.split(".")
                    parts = parts[: len(parts) - node.level + 1]
                    base = ".".join([*parts, base] if base else parts)
                for alias in node.names:
                    local = alias.asname or alias.name
                    if base == "os" and alias.name == "environ":
                        self.environ_names.add(local)
                    elif base == "os" and alias.name == "getenv":
                        self.getenv_names.add(local)
                    else:
                        self.imports[local] = (base, alias.name)
        for node in tree.body:
            target = value = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                target, value = node.target, node.value
            if isinstance(target, ast.Name) and value is not None:
                constant = self._literal(value)
                if constant is not None:
                    self.constants[target.id] = constant

    def _literal(self, node: ast.AST) -> object:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            items: list[str] = []
            for elt in node.elts:
                if isinstance(elt, ast.Starred) and isinstance(elt.value, ast.Name):
                    inner = self.constants.get(elt.value.id)
                    if not isinstance(inner, tuple):
                        return None
                    items.extend(inner)
                elif isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    items.append(elt.value)
                else:
                    return None
            return tuple(items)
        return None


def _own_nodes(body: Iterable[ast.AST]) -> Iterator[ast.AST]:
    """Every node of a body, not descending into nested functions or classes (lambdas stay)."""
    stack = list(body)
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                stack.append(child)


def _functions(tree: ast.Module) -> Iterator[tuple[str, ast.AST | None]]:
    """`(qualname, node)` for the module body (node None) and every function, nested ones included."""
    yield "<module>", None

    def visit(nodes: Iterable[ast.AST], prefix: str) -> Iterator[tuple[str, ast.AST | None]]:
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = f"{prefix}{node.name}"
                yield qualname, node
                yield from visit(node.body, f"{qualname}.")
            elif isinstance(node, ast.ClassDef):
                yield from visit(node.body, f"{prefix}{node.name}.")

    yield from visit(tree.body, "")


class _Scope:
    """What one function body binds: parameters, loop variables, local assignments, mapping aliases."""

    def __init__(self, module: _Module, func: ast.AST | None, qualname: str, kind: MappingKind) -> None:
        self.module = module
        self.qualname = qualname
        self.kind = kind
        self.params: list[str] = []
        self.loops: dict[str, list[ast.AST]] = {}
        self.assigns: dict[str, list[ast.AST]] = {}
        self.aliases: set[str] = set()
        if isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = func.args
            for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]:
                self.params.append(arg.arg)
                if kind.is_alias_param(module.name, arg):
                    self.aliases.add(arg.arg)
            body: list[ast.AST] = list(func.body)
        else:
            body = [n for n in module.tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        self.nodes = list(_own_nodes(body))
        for node in self.nodes:
            if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)) and isinstance(node.target, ast.Name):
                self.loops.setdefault(node.target.id, []).append(node.iter)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    self._bind(target, node.value)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                self._bind(node.target, node.value)
        for name, values in self.assigns.items():
            if any(kind.aliases_in(self, v) for v in values):
                self.aliases.add(name)

    def _bind(self, target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self.assigns.setdefault(target.id, []).append(value)
        elif isinstance(target, ast.Tuple) and isinstance(value, ast.Tuple) and len(target.elts) == len(value.elts):
            for t, v in zip(target.elts, value.elts):
                self._bind(t, v)

    def is_mapping(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name) and node.id in self.aliases:
            return True
        return self.kind.is_base(self, node)

    def mentions(self, text: str) -> bool:
        return any(isinstance(n, ast.Constant) and n.value == text for n in self.nodes)

    def resolve(self, node: ast.AST, walker: Walker, depth: int = 0) -> _Resolved:
        if depth > 8:
            return _unknown()
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return _Resolved({node.value}) if node.value else _unknown()
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _CASE_METHODS:
            inner = self.resolve(node.func.value, walker, depth + 1)
            inner.names = {getattr(n, node.func.attr)() for n in inner.names}
            return inner
        if isinstance(node, ast.Name):
            name = node.id
            if name in self.params:
                return _Resolved(param=self.params.index(name))
            if name in self.loops:
                out = _Resolved()
                for iterable in self.loops[name]:
                    out.merge(self.resolve_collection(iterable, walker, depth + 1))
                return out
            if name in self.assigns:
                out = _Resolved()
                for value in self.assigns[name]:
                    out.merge(self._resolve_value(value, walker, depth + 1))
                return out
            return walker.constant(self.module, name, str)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            target = self.module.imports.get(node.value.id)
            if target and target[1] is None:
                return walker.module_constant(target[0], node.attr, str)
        return _unknown()

    def _resolve_value(self, value: ast.AST, walker: Walker, depth: int) -> _Resolved:
        # `entry.get("api_key_env", "LINEAR_API_KEY")`: a config picks the key; the default is read.
        if (
            isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "get"
            and not self.is_mapping(value.func.value) and len(value.args) == 2
        ):
            out = self.resolve(value.args[1], walker, depth)
            out.configurable = True
            return out
        return self.resolve(value, walker, depth)

    def resolve_collection(self, node: ast.AST, walker: Walker, depth: int) -> _Resolved:
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            out = _Resolved()
            for elt in node.elts:
                part = (
                    self.resolve_collection(elt.value, walker, depth + 1) if isinstance(elt, ast.Starred)
                    else self.resolve(elt, walker, depth + 1)
                )
                out.merge(part)
            return out
        if isinstance(node, ast.Name):
            if node.id in self.assigns:
                out = _Resolved()
                for value in self.assigns[node.id]:
                    out.merge(self.resolve_collection(value, walker, depth + 1))
                return out
            return walker.constant(self.module, node.id, tuple)
        if (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id in ("sorted", "tuple", "list") and node.args
        ):
            return self.resolve_collection(node.args[0], walker, depth + 1)
        return _unknown()


class Walker:
    """Every read of one kind of mapping in a set of modules."""

    def __init__(self, sources: dict[str, str], kind: MappingKind) -> None:
        packages = {name.rpartition(".")[0] for name in sources}
        self.kind = kind
        self.modules = {
            name: _Module(name, ast.parse(text), name in packages) for name, text in sources.items()
        }
        self.helpers: dict[tuple[str, str], tuple[int, bool]] = {}

    def module_constant(self, module: str, name: str, kind: type) -> _Resolved:
        target = self.modules.get(module)
        value = target.constants.get(name) if target else None
        if kind is str and isinstance(value, str):
            return _Resolved({value})
        if kind is tuple and isinstance(value, tuple):
            return _Resolved(set(value))
        return _unknown()

    def constant(self, module: _Module, name: str, kind: type) -> _Resolved:
        if name in module.constants:
            return self.module_constant(module.name, name, kind)
        target = module.imports.get(name)
        if target and target[1] is not None:
            return self.module_constant(target[0], target[1], kind)
        return _unknown()

    def _callee(self, scope: _Scope, func: ast.AST) -> tuple[str, str] | None:
        if isinstance(func, ast.Name):
            if func.id in scope.module.functions:
                return scope.module.name, func.id
            target = scope.module.imports.get(func.id)
            if target and target[1] is not None:
                return target[0], target[1]
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            target = scope.module.imports.get(func.value.id)
            if target and target[1] is None:
                return target[0], func.attr
        return None

    def _reads(self, scope: _Scope) -> Iterator[tuple[int, ast.AST | None, tuple[str, str] | None]]:
        """`(line, key node or None for a whole-mapping read, the helper it goes through)`."""
        for node in scope.nodes:
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) and scope.is_mapping(func.value):
                    if func.attr in self.kind.read_methods and node.args:
                        yield node.lineno, node.args[0], None
                    elif func.attr in _WHOLE_METHODS:
                        yield node.lineno, None, None
                elif self.kind.getenv and (
                    (isinstance(func, ast.Attribute) and func.attr == "getenv" and isinstance(func.value, ast.Name)
                     and func.value.id in scope.module.os_aliases)
                    or (isinstance(func, ast.Name) and func.id in scope.module.getenv_names)
                ):
                    if node.args:
                        yield node.lineno, node.args[0], None
                else:
                    callee = self._callee(scope, func)
                    if callee is not None and callee in self.helpers:
                        yield node.lineno, self._argument(node, callee, self.helpers[callee][0]), callee
            elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load) and scope.is_mapping(node.value):
                yield node.lineno, node.slice, None
            elif isinstance(node, ast.Compare):
                for op, right in zip(node.ops, node.comparators):
                    if isinstance(op, (ast.In, ast.NotIn)) and scope.is_mapping(right):
                        yield node.lineno, node.left, None
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)) and scope.is_mapping(node.iter):
                yield getattr(node, "lineno", getattr(node.iter, "lineno", 0)), None, None

    def _argument(self, call: ast.Call, callee: tuple[str, str], index: int) -> ast.AST | None:
        if index < len(call.args) and not any(isinstance(a, ast.Starred) for a in call.args[: index + 1]):
            return call.args[index]
        func = self.modules[callee[0]].functions.get(callee[1]) if callee[0] in self.modules else None
        if func is not None:
            args = func.args
            names = [a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]]
            for keyword in call.keywords:
                if keyword.arg is not None and keyword.arg in names and names.index(keyword.arg) == index:
                    return keyword.value
        return None

    def sites(self) -> list[Site]:
        scopes = [
            _Scope(module, func, qualname, self.kind)
            for module in self.modules.values()
            for qualname, func in _functions(module.tree)
        ]
        # Helpers first, to a fixed point: a helper's caller that passes its own
        # parameter on is a helper too. Only top-level functions are callable by name.
        while True:
            before = dict(self.helpers)
            for scope in scopes:
                for _line, key, _via in self._reads(scope):
                    if key is None:
                        continue
                    found = scope.resolve(key, self)
                    if found.param is not None and "." not in scope.qualname:
                        self.helpers[(scope.module.name, scope.qualname)] = (found.param, found.configurable)
            if self.helpers == before:
                break
        out: list[Site] = []
        for scope in scopes:
            for line, key, via in self._reads(scope):
                if key is None:
                    out.append(Site(scope.module.name, scope.qualname, line, frozenset(), False))
                    continue
                found = scope.resolve(key, self)
                if found.param is not None and (scope.module.name, scope.qualname) in self.helpers:
                    continue  # the helper's own read; its callers are the sites
                configurable = found.configurable or bool(via and self.helpers[via][1])
                out.append(Site(
                    scope.module.name, scope.qualname, line, frozenset(found.names),
                    found.known and found.param is None and bool(found.names), configurable,
                ))
        return sorted(out, key=lambda s: (s.module, s.line, s.function))


# --- The process environment --------------------------------------------------------


def _is_environ(scope: _Scope, node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute) and node.attr == "environ":
        return isinstance(node.value, ast.Name) and node.value.id in scope.module.os_aliases
    return isinstance(node, ast.Name) and node.id in scope.module.environ_names


def _environ_value(scope: _Scope, node: ast.AST) -> bool:
    if scope.is_mapping(node):
        return True
    if isinstance(node, ast.IfExp):
        return _environ_value(scope, node.body) or _environ_value(scope, node.orelse)
    if isinstance(node, ast.BoolOp):
        return any(_environ_value(scope, v) for v in node.values)
    return False


def _env_param(module: str, arg: ast.arg) -> bool:
    annotation = ast.unparse(arg.annotation) if arg.annotation else ""
    return arg.arg in ("env", "environ") and "Mapping[str, str]" in annotation


#: `os.environ` (or `environ` from os), a local holding it, or an `env`/`environ`
#: parameter typed `Mapping[str, str]`.
ENVIRON = MappingKind(
    read_methods=frozenset({"get", "setdefault", "__getitem__"}),
    getenv=True,
    is_base=_is_environ,
    is_alias_param=_env_param,
    aliases_in=_environ_value,
)


# --- A loaded .agent-audit-kit.yml -----------------------------------------------------

#: The functions whose result is the loaded config: `_load_config` everywhere, the
#: config-gate's `_yaml` (the file as an edit leaves it).
CONFIG_LOADERS = frozenset({("*", "_load_config"), ("agent_audit_kit.gate.protect", "_yaml")})
CONFIG_FILE = ".agent-audit-kit.yml"


def _loader_call(scope: _Scope, node: ast.AST) -> bool:
    if isinstance(node, ast.BoolOp):  # `load_yaml(...) or {}`
        return any(_loader_call(scope, v) for v in node.values)
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
    if ("*", name) in CONFIG_LOADERS or (scope.module.name, name) in CONFIG_LOADERS:
        return True
    # A scanner that reads the file itself: `load_yaml(...)` in a function naming it.
    return name == "load_yaml" and scope.mentions(CONFIG_FILE)


def _config_param(module: str, arg: ast.arg) -> bool:
    # Scanners take MCP configs as `config` parameters; theirs are never this file.
    if module.startswith("agent_audit_kit.scanners."):
        return False
    annotation = ast.unparse(arg.annotation) if arg.annotation else ""
    return arg.arg == "config" and annotation.startswith(("dict[", "Mapping["))


#: `_load_config(...)`, a local holding a loaded config, or a `config` parameter
#: typed `dict[...]` or `Mapping[...]` outside the scanners.
CONFIG = MappingKind(
    read_methods=frozenset({"get"}),
    getenv=False,
    is_base=_loader_call,
    is_alias_param=_config_param,
    aliases_in=_loader_call,
)
