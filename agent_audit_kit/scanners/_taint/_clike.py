"""What the Java, Kotlin, C#, Go and Rust adapters share: one value graph per tool handler.

The three grammars name their nodes differently but write the same shapes: a
method call on a receiver, a constructor, a member read, a string built from
literal parts and values, a declaration, an assignment, a `for` over a
collection, a lambda. A `Syntax` (one per language, in `_jvm.py`, `_csharp.py`,
`_go.py` and `_rust.py`) reads each of those shapes out of its own node types,
and a `Family` (one for the JVM languages, one each for C#, Go and Rust) knows
the sinks, sanitizers and functions that pass a value through, and may read
its own containment checks (`Family.checked`, `Family.prebind`). This module turns a handler into a `Graph`
(`_core.py`) the way `_ts.py` does for TypeScript: names are flow-insensitive,
each node is read once, in one pre-pass and one pass after its children, and a
call to a method the same file defines is followed one hop through a memoized
per-parameter summary.

A tool argument is seeded with every sink class. A value carries a bit when it
is built from a value that carries it: a member or element read, a string
concatenation or template, a ternary, an array or collection literal, a method
called on it, or one of the functions a family lists as passing its arguments
through. A method called on a value the graph does not know returns nothing,
and so does an unknown constructor: a lookup in an allowlist (`ALLOWED.get(x)`)
is not followed.

Grammar API: only `Parser`, `Language` and `Node.type`, `children`, `is_named`,
`child_by_field_name`, `start_byte`, `end_byte`, `start_point`, `id` and
`descendant_count`, as in `_ts.py`.
"""

from __future__ import annotations

import heapq
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from ._core import (
    ALL,
    HTTP,
    MAX_ENTRY_POINTS,
    MAX_HELPER_PARAMS,
    MAX_NODES,
    MAX_VIA,
    PATH,
    EntryPoint,
    Flow,
    Graph,
    TooManyNodes,
)

# A URL whose host is fixed before this point (as `_ts.py` reads it).
FIXED_HOST_RE = re.compile(r"(?:[^/\x00]*://[^/?#\x00]+|\x00[^/?#:]*)[/?#]")
DESC_CAP = 256
# A check whose name says it checks containment, in an `if` condition.
CONTAINMENT_NAME_RE = re.compile(r"(?i)within|inside|allowed|contain|subpath|issafe|safepath|underroot")
# Methods whose result is a normalised path: a `startsWith` on it is a containment check.
NORMALISING = frozenset({
    "normalize", "toRealPath", "getCanonicalPath", "getCanonicalFile", "canonicalPath",
    "canonicalFile", "GetFullPath",
})
STARTS_WITH = frozenset({"startsWith", "StartsWith"})

# What a sink may require of the value besides a tool argument's bit: a string
# built by concatenation, a template or a formatter (SQL), or a `File`/`Path`
# value (a method that reads or writes the file it names). Each is a flag
# propagated over the same graph after the pass, so a name bound later in the
# source than the sink that reads it still carries it.
BUILT = 1
FILE = 2


@dataclass
class Call:
    """One call, as every grammar writes it."""

    receiver: Any | None
    name: str
    args: list[Any]
    new: bool = False
    initializer: list[tuple[str, Any]] = field(default_factory=list)
    lambdas: list[Any] = field(default_factory=list)


@dataclass(frozen=True)
class Param:
    name: str
    type: str
    annotations: tuple[str, ...]


@dataclass
class Entry:
    """A tool handler: the function, how each parameter is seeded, what registered it.

    `seeds[i]` is None for an injected parameter, () for a parameter that is
    the tool's input as a whole, or the member paths under it that are
    (`(("arguments",),)` for a request object)."""

    fn: Any
    seeds: list[tuple[tuple[str, ...], ...] | None]
    point: EntryPoint


def named(node: Any) -> list[Any]:
    return [child for child in node.children if child.is_named and "comment" not in child.type]


class Syntax:
    """One grammar's view of the shapes the engine reads. Every method returns
    None for a node that is not that shape."""

    lang = ""
    identifiers: frozenset[str] = frozenset({"identifier"})
    this_types: frozenset[str] = frozenset({"this"})
    functions: frozenset[str] = frozenset()
    lambdas: frozenset[str] = frozenset()
    call_types: frozenset[str] = frozenset()
    # Nodes that only wrap a statement (Rust's `expression_statement` around an
    # `if`): a check in that `if` guards to the end of the block holding the
    # wrapper, not to the wrapper's own end.
    transparent: frozenset[str] = frozenset()

    def __init__(self, file: File) -> None:
        self.file = file
        self._calls: dict[int, Call | None] = {}

    def text(self, node: Any, cap: int | None = None) -> str:
        return self.file.text(node, cap)

    def call(self, node: Any) -> Call | None:
        """The call `node` writes, read once per node: the file walk, the
        pre-pass and the main pass all ask."""
        if node.type not in self.call_types:
            return None
        key = node.id
        if key not in self._calls:
            self._calls[key] = self.call_view(node)
        return self._calls[key]

    # Each of these is overridden per grammar.
    def call_view(self, node: Any) -> Call | None: ...
    def wrapped(self, node: Any) -> Any | None: ...
    def member(self, node: Any) -> tuple[Any, str] | None: ...
    def index(self, node: Any) -> Any | None: ...
    def string(self, node: Any) -> list[str | tuple[str, Any]] | None: ...
    def binary(self, node: Any) -> tuple[Any, str, Any] | None: ...
    def choice(self, node: Any) -> list[Any] | None: ...
    def collection(self, node: Any) -> list[Any] | None: ...
    def bindings(self, node: Any) -> list[tuple[Any, Any | None, bool]] | None: ...
    def returned(self, node: Any) -> Any | None: ...
    def expression_body(self, fn: Any) -> Any | None: ...
    def params(self, fn: Any) -> list[Param]:
        return []

    def condition(self, node: Any) -> Any | None: ...
    def target_names(self, target: Any) -> list[str]:
        return []

    def method_name(self, node: Any) -> str | None: ...
    def class_name(self, node: Any) -> str | None: ...
    def imports(self, node: Any) -> list[tuple[str, str]] | None: ...
    def declarations(self, node: Any) -> list[tuple[str, str, Any | None]] | None: ...

    def ident(self, node: Any | None) -> str | None:
        if node is not None and node.type in self.identifiers:
            return self.text(node, 128)
        return None

    def unwrap(self, node: Any | None) -> Any | None:
        for _ in range(16):
            if node is None:
                return None
            inner = self.wrapped(node)
            if inner is None:
                return node
            node = inner
        return node

    def literal(self, node: Any | None, cap: int = 512) -> str | None:
        """The text of a string with no substitution in it; None for anything else."""
        node = self.unwrap(node)
        if node is None:
            return None
        parts = self.string(node)
        if parts is None or any(not isinstance(part, str) for part in parts):
            return None
        return "".join(parts)[:cap]  # type: ignore[arg-type]

    def dotted(self, node: Any | None) -> str | None:
        """`a.b.C` for a receiver written as names only."""
        node = self.unwrap(node)
        parts: list[str] = []
        for _ in range(8):
            if node is None:
                return None
            name = self.ident(node)
            if name is not None:
                parts.append(name)
                return ".".join(reversed(parts))
            member = self.member(node)
            if member is None:
                return None
            parts.append(member[1])
            node = self.unwrap(member[0])
        return None


class Family:
    """Sinks, sanitizers and pass-through functions for a group of languages."""

    rule_of_bit: dict[int, str] = {}
    framework_names: dict[str, str] = {}
    # Calls whose result is a normalised path, and the check that, on one, is a
    # containment check (`_prepass` reads both).
    normalising: frozenset[str] = NORMALISING
    starts_with: frozenset[str] = STARTS_WITH

    # Kinds a declaration gives a name, file-wide, by its declared type or its value.
    def kind(self, type_text: str, value_text: str) -> str | None: ...
    def entries(self, file: File) -> None: ...
    def classify(self, unit: Unit, node: Any, call: Call) -> bool:
        return False
    def assigned(self, unit: Unit, target: Any, value: Any) -> None: ...
    def finish(self, unit: Unit) -> None: ...

    def prebind(self, unit: Unit, target: Any, value: Any) -> None:
        """A binding, read in source order before the pass: a name bound from a
        normalising call holds a normalised path from here on."""
        if unit._normalises(value):
            for name in unit.syntax.target_names(target) or ():
                unit._normalised.add(name)

    def checked(self, unit: Unit, call: Call) -> list[str] | None:
        """The names a call in an `if` condition guards, or None to read it the
        default way (`Unit._checked`)."""
        return None


class File:
    """One parsed file: its imports, classes, methods, tool handlers and graphs."""

    def __init__(self, src: bytes, root: Any, syntax_cls: type[Syntax], family: Family) -> None:
        self.src = src
        self.family = family
        self.syntax = syntax_cls(self)
        syn = self.syntax
        count = getattr(root, "descendant_count", None)
        if count is not None and count > MAX_NODES:
            raise TooManyNodes(f"{syn.lang} syntax tree of {count:,} nodes, over the data-flow check's {MAX_NODES:,}")
        self.imports: dict[str, str] = {}
        self.wildcards: list[str] = []
        self._imported: dict[tuple[str, ...], bool] = {}
        self.classes: set[str] = set()
        self.methods: dict[str, list[Any]] = {}
        self.kinds: dict[str, str] = {}
        self.calls: list[Any] = []
        self.entries: list[Entry] = []
        self.registrations = 0
        self._graphs: dict[tuple[int, bool], Unit] = {}
        self._summaries: dict[tuple[int, int], tuple[int, list[tuple[int, str, int, tuple[str, ...]]]]] = {}
        self._named_summaries: dict[tuple[str, int], tuple[int, list[tuple[int, str, int, tuple[str, ...]]]]] = {}
        seen = 0
        stack = [root]
        while stack:
            node = stack.pop()
            seen += 1
            kind = node.type
            if kind in syn.functions:
                name = syn.method_name(node)
                if name is not None:
                    self.methods.setdefault(name, []).append(node)
            imported = syn.imports(node)
            if imported:
                for alias, target in imported:
                    if alias == "*":
                        self.wildcards.append(target)
                    else:
                        self.imports.setdefault(alias, target)
            klass = syn.class_name(node)
            if klass:
                self.classes.add(klass)
            declared = syn.declarations(node)
            if declared:
                for name, type_text, value in declared:
                    found = family.kind(type_text, self.text(value, 200) if value is not None else "")
                    if found:
                        self.kinds.setdefault(name, found)
            if syn.call(node) is not None:
                self.calls.append(node)
            stack.extend(child for child in reversed(node.children) if child.is_named)
        if count is None and seen > MAX_NODES:
            raise TooManyNodes(f"{syn.lang} syntax tree of {seen:,} nodes, over the data-flow check's {MAX_NODES:,}")
        self.budget = 4 * seen + 50_000
        family.entries(self)

    def text(self, node: Any, cap: int | None = None) -> str:
        end = node.end_byte if cap is None else min(node.end_byte, node.start_byte + cap)
        return self.src[node.start_byte:end].decode("utf-8", errors="replace")

    def class_from(self, simple: str, package: str) -> bool:
        """Whether `simple`, as this file names it, can be the class in `package`:
        imported from there, or not imported from anywhere else."""
        found = self.imports.get(simple)
        return found is None or found == f"{package}.{simple}" or found.startswith(f"{package}.{simple}.")

    def imports_from(self, prefixes: tuple[str, ...]) -> bool:
        """Whether an import names a package under one of `prefixes`; read once per
        prefix set, since sink checks ask it per call."""
        found = self._imported.get(prefixes)
        if found is None:
            found = self._imported[prefixes] = any(
                target.startswith(prefixes) for target in (*self.imports.values(), *self.wildcards)
            )
        return found

    def add(self, entry: Entry) -> None:
        if self.registrations >= MAX_ENTRY_POINTS:
            return
        self.registrations += 1
        self.entries.append(entry)

    # -- analysis ---------------------------------------------------------------

    def unit(self, fn: Any, follow: bool) -> Unit:
        key = (fn.id, follow)
        found = self._graphs.get(key)
        if found is None:
            found = self._graphs[key] = Unit(self, fn, follow)
        return found

    def spend(self, nodes: int) -> None:
        self.budget -= nodes
        if self.budget < 0:
            raise TooManyNodes(f"{self.syntax.lang} functions nested too deeply for the data-flow check to read each once")

    def summary(self, fn: Any, index: int) -> tuple[int, list[tuple[int, str, int, tuple[str, ...]]]]:
        """What parameter `index` of `fn` reaches: the bits its returns carry,
        and (bit, sink, line, names) for each sink it reaches."""
        key = (fn.id, index)
        found = self._summaries.get(key)
        if found is not None:
            return found
        unit = self.unit(fn, False)
        params = unit.params_of(fn)
        seeds: dict[int, int] = {}
        if index < len(params):
            seeds[unit.graph.name(params[index].name)] = ALL
        mask, pred = unit.graph.propagate(seeds)
        returned = 0
        for vertex, keep in unit.returns.get(fn.id, ()):
            returned |= mask[vertex] & keep
        reached = []
        for sink in unit.sinks:
            bits, vertex = sink.reached(mask, unit)
            if bits:
                reached.append((bits, sink.label, sink.line, unit.graph.via(pred, vertex)))
        result = (returned, reached)
        self._summaries[key] = result
        return result

    def summary_of(self, name: str, targets: list[Any], index: int) -> tuple[int, list[tuple[int, str, int, tuple[str, ...]]]]:
        key = (name, index)
        found = self._named_summaries.get(key)
        if found is None:
            returned = 0
            reached: list[tuple[int, str, int, tuple[str, ...]]] = []
            for target in targets:
                bits, sinks = self.summary(target, index)
                returned |= bits
                reached.extend(sinks)
            found = self._named_summaries[key] = (returned, reached)
        return found

    def flows(self) -> list[Flow]:
        """Every flow from every handler. A handler written inside another
        (a registration lambda inside a tool method) is read with it, its
        parameters seeded in the outer one's graph, so each node is read once."""
        unique: dict[int, Entry] = {}
        for entry in self.entries:
            unique.setdefault(entry.fn.id, entry)
        ordered = sorted(unique.values(), key=lambda e: (e.fn.start_byte, -e.fn.end_byte))
        groups: list[tuple[Any, list[Entry]]] = []
        for entry in ordered:
            if groups and entry.fn.end_byte <= groups[-1][0].end_byte:
                groups[-1][1].append(entry)
            else:
                groups.append((entry.fn, [entry]))
        out: list[Flow] = []
        reported: dict[tuple[str, int], int] = {}
        for fn, members in groups:
            out.extend(self._group_flows(fn, members, reported))
        return out

    def _group_flows(self, fn: Any, members: list[Entry], reported: dict[tuple[str, int], int]) -> list[Flow]:
        unit = self.unit(fn, True)
        rule_of = self.family.rule_of_bit
        seeds: dict[int, int] = {}
        for entry in members:
            for param, spec in zip(unit.params_of(entry.fn), entry.seeds):
                if spec == ():
                    seeds[unit.graph.name(param.name)] = ALL
        for vertex in unit.root_sources:
            seeds[vertex] = ALL
        mask, pred = unit.graph.propagate(seeds)
        entry_at = _innermost(members, [sink.offset for sink in unit.sinks] + [hop.offset for hop in unit.hops])
        out = []
        for sink in unit.sinks:
            bits, vertex = sink.reached(mask, unit)
            if bits:
                out.append(Flow(rule_of[bits], sink.line, entry_at[sink.offset], sink.label, unit.graph.via(pred, vertex), None))
        for hop in unit.hops:
            for index, arg in enumerate(hop.args[:MAX_HELPER_PARAMS]):
                if arg is None:
                    continue
                done = reported.get((hop.name, index), 0)
                new = mask[arg] & ~done
                if not new:
                    continue
                reported[(hop.name, index)] = done | new
                before = unit.graph.via(pred, arg)
                _returned, reached = self.summary_of(hop.name, hop.targets, index)
                for bit, label, line, after in reached:
                    if bit & new:
                        via = tuple(dict.fromkeys(before + after))[:MAX_VIA]
                        out.append(Flow(rule_of[bit], line, entry_at[hop.offset], label, via, hop.name))
        return out


def _innermost(members: list[Entry], offsets: list[int]) -> dict[int, EntryPoint]:
    """The innermost handler of a group holding each offset, in one sweep."""
    spans = sorted((member.fn.start_byte, -member.fn.end_byte, -index) for index, member in enumerate(members))
    found: dict[int, EntryPoint] = {}
    stack: list[tuple[int, EntryPoint]] = []
    position = 0
    for offset in sorted(set(offsets)):
        while position < len(spans) and spans[position][0] <= offset:
            start, negative_end, negative_index = spans[position]
            while stack and stack[-1][0] <= start:
                stack.pop()
            stack.append((-negative_end, members[-negative_index].point))
            position += 1
        while stack and stack[-1][0] <= offset:
            stack.pop()
        found[offset] = stack[-1][1] if stack else members[0].point
    return found


class Sink:
    __slots__ = ("bit", "label", "line", "offset", "args", "need")

    def __init__(self, bit: int, label: str, line: int, offset: int, args: list[tuple[int, int]], need: int) -> None:
        self.bit = bit
        self.label = label
        self.line = line
        self.offset = offset
        self.args = args
        self.need = need

    def reached(self, mask: list[int], unit: Unit) -> tuple[int, int]:
        for vertex, keep in self.args:
            if mask[vertex] & keep & self.bit and (not self.need or unit.kind_mask[vertex] & self.need):
                return self.bit, vertex
        return 0, -1


class Hop:
    __slots__ = ("name", "targets", "args", "offset", "result")

    def __init__(self, name: str, targets: list[Any], args: list[int | None], offset: int, result: int) -> None:
        self.name = name
        self.targets = targets
        self.args = args
        self.offset = offset
        self.result = result


class Unit:
    """The graph of one function and everything written inside it."""

    def __init__(self, file: File, fn: Any, follow: bool) -> None:
        self.file = file
        self.syntax = file.syntax
        self.family = file.family
        self.fn = fn
        self.follow = follow
        self.graph = Graph()
        self.sinks: list[Sink] = []
        self.hops: list[Hop] = []
        self.returns: dict[int, list[tuple[int, int]]] = {}
        self.built: set[int] = set()
        self.fileobj: set[int] = set()
        self.kind_mask: list[int] = []
        self.root_sources: list[int] = []
        self.state: dict[str, Any] = {}
        self._val: dict[int, int] = {}
        self._desc: dict[int, str] = {}
        self._chain: dict[int, tuple[str, tuple[str, ...]]] = {}
        self._roots: dict[str, list[tuple[str, ...]]] = {}
        self._root_vertices: dict[str, int] = {}
        self._guarded: dict[int, frozenset[str]] = {}
        self._normalised: set[str] = set()
        self._params: dict[int, list[Param]] = {}
        if follow:
            for entry in file.entries:
                if entry.fn.start_byte >= fn.start_byte and entry.fn.end_byte <= fn.end_byte:
                    for param, spec in zip(self.params_of(entry.fn), entry.seeds):
                        if spec:
                            self._roots.setdefault(param.name, []).extend(spec)
        order = self._prepass()
        file.spend(len(order))
        for node, owner in reversed(order):
            self._value(node, owner)
        for hop in self.hops:
            for index, arg in enumerate(hop.args[:MAX_HELPER_PARAMS]):
                if arg is not None:
                    returned, _reached = file.summary_of(hop.name, hop.targets, index)
                    self.graph.edge(arg, hop.result, returned)
        self.family.finish(self)
        self._kinds()

    def _kinds(self) -> None:
        """Carry the built-string and file-value flags along the graph's edges,
        from the values made that way and the names the file declares as files."""
        seeds: dict[int, int] = {}
        for vertex in self.built:
            seeds[vertex] = seeds.get(vertex, 0) | BUILT
        for vertex in self.fileobj:
            seeds[vertex] = seeds.get(vertex, 0) | FILE
        kinds = self.file.kinds
        for name, vertex in self.graph.names.items():
            if kinds.get(name) == "file":
                seeds[vertex] = seeds.get(vertex, 0) | FILE
        self.kind_mask, _pred = self.graph.propagate(seeds)

    # -- helpers ----------------------------------------------------------------

    def params_of(self, fn: Any) -> list[Param]:
        found = self._params.get(fn.id)
        if found is None:
            found = self._params[fn.id] = self.syntax.params(fn)
        return found

    def v(self, node: Any | None) -> int | None:
        return None if node is None else self._val.get(node.id)

    def set(self, node: Any, vertex: int | None) -> None:
        if vertex is not None:
            self._val[node.id] = vertex

    def desc(self, node: Any | None) -> str:
        return "\x00" if node is None else self._desc.get(node.id, "\x00")

    def join(self, node: Any, parts: Iterable[tuple[int | None, int]], new: bool = False) -> int | None:
        live = [(vertex, keep) for vertex, keep in parts if vertex is not None and keep]
        if not live:
            return None
        if len(live) == 1 and live[0][1] == ALL and not new:
            self._val[node.id] = live[0][0]
            return live[0][0]
        out = self.graph.vertex()
        for vertex, keep in live:
            self.graph.edge(vertex, out, keep)
        self._val[node.id] = out
        return out

    def bind_name(self, name: str, vertex: int | None) -> None:
        if vertex is not None:
            self.graph.edge(vertex, self.graph.name(name))

    def base_name(self, node: Any | None) -> str | None:
        """The name a member or element chain starts from (`opts` in `opts.cmd`)."""
        syn = self.syntax
        node = syn.unwrap(node)
        for _ in range(8):
            if node is None:
                return None
            name = syn.ident(node)
            if name is not None:
                return name
            member = syn.member(node)
            if member is not None:
                node = syn.unwrap(member[0])
                continue
            inner = syn.index(node)
            if inner is None:
                return None
            node = syn.unwrap(inner)
        return None

    def bind(self, target: Any | None, vertex: int | None) -> None:
        if target is None or vertex is None:
            return
        syn = self.syntax
        target = syn.unwrap(target)
        name = syn.ident(target)
        if name is not None:
            self.graph.edge(vertex, self.graph.name(name))
            return
        if syn.member(target) is not None or syn.index(target) is not None:
            # `opts.cmd = value`: the object now holds it.
            base = self.base_name(target)
            if base is not None:
                self.graph.edge(vertex, self.graph.name(base))
            return
        for each in syn.target_names(target) or ():
            self.graph.edge(vertex, self.graph.name(each))

    def add_sink(self, node: Any, bit: int, label: str, values: list[Any], need: int = 0) -> None:
        """A sink at `node`, dangerous when one of `values` carries `bit` (and
        the `need` flag, `BUILT` or `FILE`). A name a containment check guards
        here loses the path bit."""
        guarded = self._guarded.get(node.id, frozenset())
        args: list[tuple[int, int]] = []
        for value in values:
            if value is None:
                continue
            vertex = value if isinstance(value, int) else self.v(value)
            if vertex is None:
                continue
            name = None if isinstance(value, int) else self.syntax.ident(self.syntax.unwrap(value))
            args.append((vertex, ALL & ~PATH if name is not None and name in guarded else ALL))
        if args:
            self.sinks.append(Sink(bit, label, int(node.start_point[0]) + 1, node.start_byte, args, need))

    def string_desc(self, node: Any | None) -> str:
        """Literal text of a string value, with each substitution written as \\x00."""
        return self.desc(self.syntax.unwrap(node))

    # -- the pre-pass: source order ---------------------------------------------

    def _prepass(self) -> list[tuple[Any, int]]:
        """Every node in source order with the function it sits in, and the
        containment checks in `if` conditions, each guarding the names it
        checks from there to the end of the block holding the `if`."""
        syn = self.syntax
        order: list[tuple[Any, int]] = []
        active: dict[str, int] = {}
        ends: list[tuple[int, str]] = []
        stack: list[tuple[Any, int, int, int]] = [(self.fn, self.fn.id, -1, self.fn.end_byte)]
        while stack:
            node, owner, guard_end, parent_end = stack.pop()
            start = node.start_byte
            while ends and ends[0][0] < start:
                _end, name = heapq.heappop(ends)
                active[name] -= 1
            order.append((node, owner))
            inner = owner
            if node.id != self.fn.id and (node.type in syn.functions or node.type in syn.lambdas):
                inner = node.id
                guard_end = -1
            call = syn.call(node)
            if call is not None:
                if guard_end >= 0:
                    for name in self._checked(call):
                        active[name] = active.get(name, 0) + 1
                        heapq.heappush(ends, (guard_end, name))
                if active:
                    names = [syn.ident(syn.unwrap(arg)) for arg in call.args]
                    if call.receiver is not None:
                        names.append(syn.ident(syn.unwrap(call.receiver)))
                    guarded = frozenset(n for n in names if n is not None and active.get(n, 0) > 0)
                    if guarded:
                        self._guarded[node.id] = guarded
            else:
                for target, value, _iterates in syn.bindings(node) or ():
                    if value is not None:
                        self.family.prebind(self, target, value)
            cond = syn.condition(node)
            cond_start = cond.start_byte if cond is not None else -1
            own_end = parent_end if node.type in syn.transparent else node.end_byte
            for child in reversed(node.children):
                if not child.is_named or "comment" in child.type:
                    continue
                if cond is not None:
                    stack.append((child, inner, parent_end if child.start_byte == cond_start else -1, own_end))
                else:
                    stack.append((child, inner, guard_end, own_end))
        return order

    def _normalises(self, value: Any) -> bool:
        """A value read from a normalising call (`p.normalize()`, `Path.GetFullPath(p)`)."""
        syn = self.syntax
        node = syn.unwrap(value)
        for _ in range(6):
            call = syn.call(node) if node is not None else None
            if call is None:
                return False
            if call.name in self.family.normalising:
                return True
            node = syn.unwrap(call.receiver)
        return False

    def _checked(self, call: Call) -> list[str]:
        """The names a containment check in an `if` condition guards: the
        receiver of `startsWith` on a normalised path (a name declared from a
        normalising call, or the argument of one written in place), or the
        names a call whose name says it checks containment is given. A family
        may read its own checks first (`Family.checked`)."""
        found_by_family = self.family.checked(self, call)
        if found_by_family is not None:
            return found_by_family
        syn = self.syntax
        normalising = self.family.normalising
        if call.name in self.family.starts_with and call.receiver is not None:
            receiver = syn.unwrap(call.receiver)
            if receiver is not None and receiver.type.startswith(("unary", "prefix_unary")):
                receiver = syn.unwrap(named(receiver)[-1]) if named(receiver) else None
            name = syn.ident(receiver)
            if name is not None:
                return [name] if name in self._normalised else []
            node = receiver
            normalised = False
            for _ in range(6):
                inner = syn.call(node) if node is not None else None
                if inner is None:
                    break
                normalised = normalised or inner.name in normalising
                static = inner.receiver is None or self._is_type(inner.receiver)
                node = syn.unwrap(inner.args[0] if static and inner.args else inner.receiver)
            found = syn.ident(node)
            return [found] if normalised and found is not None else []
        if CONTAINMENT_NAME_RE.search(call.name):
            return [n for n in (syn.ident(syn.unwrap(arg)) for arg in call.args) if n is not None]
        return []

    def _is_type(self, node: Any | None) -> bool:
        name = self.syntax.dotted(node)
        return name is not None and name.rsplit(".", 1)[-1][:1].isupper()

    # -- the main pass: each node after its children ----------------------------

    def _value(self, node: Any, owner: int) -> None:
        syn = self.syntax
        kind = node.type
        if kind in syn.identifiers:
            self._val[node.id] = self.graph.name(self.file.text(node, 128))
            return
        inner = syn.wrapped(node)
        if inner is not None:
            self.set(node, self.v(inner))
            if inner.id in self._desc:
                self._desc[node.id] = self._desc[inner.id]
            return
        call = syn.call(node)
        if call is not None:
            self._call(node, call)
            return
        member = syn.member(node)
        if member is not None:
            self._member(node, member[0], member[1])
            return
        indexed = syn.index(node)
        if indexed is not None:
            self.set(node, self.v(indexed))
            return
        parts = syn.string(node)
        if parts is not None:
            self._template(node, parts)
            return
        binary = syn.binary(node)
        if binary is not None:
            self._binary(node, *binary)
            return
        branches = syn.choice(node)
        if branches is not None:
            self.join(node, ((self.v(b), ALL) for b in branches))
            return
        elements = syn.collection(node)
        if elements is not None:
            self.join(node, ((self.v(e), ALL) for e in elements))
            return
        bindings = syn.bindings(node)
        if bindings is not None:
            for target, value, _iterates in bindings:
                vertex = self.v(value)
                self.bind(target, vertex)
                if value is not None and target is not None:
                    self.family.assigned(self, target, value)
            return
        value = syn.returned(node)
        if value is not None:
            vertex = self.v(value)
            if vertex is not None:
                self.returns.setdefault(owner, []).append((vertex, ALL))
            return
        if kind in syn.functions or kind in syn.lambdas:
            body = syn.expression_body(node)
            vertex = self.v(body) if body is not None else None
            if vertex is not None:
                self.returns.setdefault(node.id, []).append((vertex, ALL))

    def _chain_of(self, node: Any | None) -> tuple[str, tuple[str, ...]] | None:
        node = self.syntax.unwrap(node)
        if node is None:
            return None
        name = self.syntax.ident(node)
        if name is not None:
            return name, ()
        return self._chain.get(node.id)

    def _rooted(self, node: Any, obj: Any | None, member: str) -> bool:
        """A member read (or a getter called with no argument) under a request
        parameter: the arguments themselves are a source, the path down to them
        carries nothing, anything else on the request (its tool name) neither."""
        chain = self._chain_of(obj)
        if chain is None or len(chain[1]) >= 6:
            return False
        chain = (chain[0], chain[1] + (member,))
        self._chain[node.id] = chain
        roots = self._roots.get(chain[0])
        if not roots:
            return False
        for root in roots:
            if chain[1][: len(root)] == root:
                label = ".".join((chain[0], *root))
                vertex = self._root_vertices.get(label)
                if vertex is None:
                    vertex = self._root_vertices[label] = self.graph.vertex(label)
                    self.root_sources.append(vertex)
                self._val[node.id] = vertex
                return True
        return True  # the request object, or a part of it that is not its arguments

    def _member(self, node: Any, obj: Any, member: str) -> None:
        if self._rooted(node, obj, member):
            return
        self.set(node, self.v(obj))

    def _template(self, node: Any, parts: list[str | tuple[str, Any]]) -> None:
        desc = ""
        fixed = False
        values: list[tuple[int | None, int]] = []
        substituted = False
        for part in parts:
            if isinstance(part, str):
                if len(desc) < DESC_CAP:
                    desc += part[:DESC_CAP]
            else:
                substituted = True
                how, what = part
                vertex = self.graph.name(what) if how == "name" else self.v(what)
                values.append((vertex, ALL & ~HTTP if fixed else ALL))
                if len(desc) < DESC_CAP:
                    desc += "\x00"
            if not fixed and FIXED_HOST_RE.match(desc):
                fixed = True
        self._desc[node.id] = desc[:DESC_CAP]
        vertex = self.join(node, values, new=True)
        if substituted and vertex is not None:
            self.built.add(vertex)

    def _binary(self, node: Any, left: Any, op: str, right: Any) -> None:
        if op == "+":
            left_desc, right_desc = self.desc(left), self.desc(right)
            keep_right = ALL & ~HTTP if FIXED_HOST_RE.match(left_desc) else ALL
            self._desc[node.id] = (left_desc + right_desc)[:DESC_CAP]
            vertex = self.join(node, ((self.v(left), ALL), (self.v(right), keep_right)), new=True)
            if vertex is not None and (left.id in self._desc or right.id in self._desc):
                self.built.add(vertex)
            return
        if op in ("??", "?:"):
            self.join(node, ((self.v(left), ALL), (self.v(right), ALL)))

    def _call(self, node: Any, call: Call) -> None:
        syn = self.syntax
        if not call.args and call.receiver is not None and not call.new and self._rooted(node, call.receiver, call.name):
            return
        if self.family.classify(self, node, call):
            return
        receiver = syn.unwrap(call.receiver)
        own = receiver is None or receiver.type in syn.this_types or (
            syn.dotted(receiver) in self.file.classes
        )
        if own and not call.new:
            targets = self.file.methods.get(call.name)
            if targets and self.follow:
                self._hop(node, call.name, targets, call.args)
            return
        if call.new or receiver is None or self._is_type(receiver):
            return
        self.set(node, self.v(receiver))
        for fn in call.lambdas:
            params = self.params_of(fn)
            if params:
                self.bind_name(params[0].name, self.v(receiver))

    def _hop(self, node: Any, name: str, targets: list[Any], args: list[Any]) -> None:
        values = [self.v(arg) for arg in args]
        if not any(vertex is not None for vertex in values):
            return
        result = self.graph.vertex()
        self._val[node.id] = result
        self.hops.append(Hop(name, targets, values, node.start_byte, result))

    # -- what families call -----------------------------------------------------

    def pass_through(self, node: Any, values: Iterable[Any], keep: int = ALL) -> int | None:
        return self.join(node, ((self.v(value), keep) for value in values))

    def path_through(self, node: Any, values: Iterable[Any]) -> int | None:
        """A path built from `values` (`filepath.Join(root, name)`): a name a
        containment check guards at this call gives it no path bit, so the check
        covers a path built in place from the name it checked."""
        guarded = self._guarded.get(node.id, frozenset())
        parts = []
        for value in values:
            name = self.syntax.ident(self.syntax.unwrap(value)) if value is not None else None
            parts.append((self.v(value), ALL & ~PATH if name is not None and name in guarded else ALL))
        return self.join(node, parts)

    def from_receiver(self, node: Any, call: Call) -> None:
        self.set(node, self.v(call.receiver))

    def mutate(self, node: Any, call: Call) -> None:
        """`sb.append(x)`, `list.add(x)`: the receiver now holds the arguments,
        and the call returns the receiver."""
        base = self.base_name(call.receiver)
        if base is not None:
            for arg in call.args:
                self.bind_name(base, self.v(arg))
        self.pass_through(node, [call.receiver, *call.args])
