"""The language-independent half of the tree-sitter taint engine.

A language adapter (`_ts.py` for TypeScript and JavaScript) turns one function
and everything written inside it into a `Graph`: a vertex per value a name or
an expression holds, and an edge wherever one value is built from another. A
tool handler's parameters seed their vertices with every sink class, and
`Graph.propagate` carries those bits along the edges. An edge may drop bits on
the way (`Number(x)` drops all of them, `path.basename(x)` drops the path bit),
and a vertex only ever gains bits, so a vertex is taken off the worklist at
most once per bit: the pass is linear in the edges, whatever shape the code has.

The recursion this replaces (`_ts_stdio_taint` through 0.6.39) re-derived each
name every time it met it, and a crafted file of a few kilobytes held it for
minutes. Nothing here recurses over the syntax tree or re-reads a value's text.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Iterator

# One bit per sink class. A tool argument carries all of them; a sanitizer
# clears some on the edge it sits on. DESER is read only by the Java, Kotlin
# and C# adapters, whose rule tables map each bit to their own ids.
SHELL = 1
EVAL = 2
PATH = 4
HTTP = 8
SQL = 16
DESER = 32
ALL = SHELL | EVAL | PATH | HTTP | SQL | DESER

RULE_OF_BIT: dict[int, str] = {
    SHELL: "AAK-TAINT-001",
    EVAL: "AAK-TAINT-002",
    PATH: "AAK-TAINT-003",
    HTTP: "AAK-TAINT-004",
    SQL: "AAK-TAINT-005",
}

# Caps. Each is stated in the limitation of every rule the engine decides, and
# a test pins it at its edge.
MAX_FILE_BYTES = 1_000_000
MAX_NODES = 2_000_000
MAX_ENTRY_POINTS = 2_000
MAX_HELPER_PARAMS = 8
# Evidence only: how many names of the path a finding prints, and how far back
# from the sink it looks for them.
MAX_VIA = 5
_VIA_STEPS = 64


class TooManyNodes(Exception):
    """The file's syntax tree is larger than the engine reads."""


@dataclass(frozen=True)
class EntryPoint:
    """A tool handler the adapter recognised, and what registered it."""

    framework: str
    shape: str
    tool: str | None
    line: int


@dataclass(frozen=True)
class Flow:
    """A tool argument reaching a sink: what the scanner reports."""

    rule_id: str
    line: int
    entry: EntryPoint
    sink: str
    via: tuple[str, ...]
    hop: str | None


def walk(node: Any) -> Iterator[Any]:
    """Every node under `node`, itself first, in document order. Iterative, so
    a deeply nested file cannot take the scan past the recursion limit."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


class Graph:
    """Values and the edges between them, for one function and its closures.

    A vertex is an int. `names` maps an identifier to the vertex every binding
    of it writes and every read of it reads: the graph is flow-insensitive, so
    a name that held a tool argument once still counts after it is rebound.
    """

    __slots__ = ("out", "label", "names", "seeds")

    def __init__(self) -> None:
        self.out: list[list[tuple[int, int]]] = []
        self.label: list[str | None] = []
        self.names: dict[str, int] = {}
        self.seeds: set[int] = set()

    def vertex(self, label: str | None = None) -> int:
        self.out.append([])
        self.label.append(label)
        return len(self.out) - 1

    def name(self, name: str) -> int:
        found = self.names.get(name)
        if found is None:
            found = self.names[name] = self.vertex(name)
        return found

    def edge(self, src: int | None, dst: int | None, keep: int = ALL) -> None:
        if src is None or dst is None or src == dst or not keep:
            return
        self.out[src].append((dst, keep))

    def propagate(self, seeds: dict[int, int]) -> tuple[list[int], list[int]]:
        """Each vertex's bits, and the vertex each first took bits from (-1 for none).

        A vertex re-enters the worklist only when it gains a bit, and it can gain
        at most six, so each edge is read at most six times.
        """
        mask = [0] * len(self.out)
        pred = [-1] * len(self.out)
        todo: deque[int] = deque()
        for vertex, bits in seeds.items():
            if bits & ~mask[vertex]:
                mask[vertex] |= bits
                todo.append(vertex)
        while todo:
            vertex = todo.popleft()
            bits = mask[vertex]
            for dst, keep in self.out[vertex]:
                new = bits & keep & ~mask[dst]
                if new:
                    if not mask[dst]:
                        pred[dst] = vertex
                    mask[dst] |= new
                    todo.append(dst)
        return mask, pred

    def via(self, pred: list[int], vertex: int) -> tuple[str, ...]:
        """Up to `MAX_VIA` names on the path into `vertex`, in the order the value
        took them, read from at most `_VIA_STEPS` steps back from the sink."""
        names: list[str] = []
        seen: set[int] = set()
        steps = 0
        while vertex >= 0 and vertex not in seen and steps < _VIA_STEPS:
            seen.add(vertex)
            label = self.label[vertex]
            if label is not None and (not names or names[-1] != label):
                names.append(label)
            vertex = pred[vertex]
            steps += 1
        names.reverse()
        return tuple(names[:MAX_VIA])
