"""SQL that a Python tool builds out of its caller's text (AAK-TAINT-005's second arm).

`cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")` is the usual shape of SQL
injection. A first version of this arm read every value formatted into any `execute` call.
On 7,915 tool and handler files from public Python MCP servers 22 of its 66 findings were
true (33%), under the 80% it had to clear, so it was left off (#1028). The 44 others had
three shapes, and none of them is read here:

- 32 put the value in a statement it cannot extend: a sqlite `PRAGMA`, or `DESCRIBE`,
  `SHOW` or `USE` on a driver that runs one statement per call. So the text has to open
  with a statement that reads or writes rows (`_STATEMENT_RE`).
- 10 formatted a number FastMCP or the tool's inputSchema had already validated. So a
  parameter has to be annotated as text or not at all, and an item read from the
  `arguments` dict, whose type is in a schema elsewhere, has to sit inside quotes.
- 2 checked or escaped the value first. So a parameter the function tests, hands to a
  function named for a check, or binds again is left alone.

Read again on 629 repositories from fresh searches (2026-12-29), the arm was right in 46 of
the 56 repositories judged, one finding each (82%), and in 38 of 48 (79%) with the servers
written to be vulnerable left out. Eight of the ten wrong ones looked the table up first
(`WHERE name = ?` with the name bound) and stopped when it was not there, so a parameter bound in
another query of the function is now left alone too, and one handed to a function named for
existence. That leaves 44 of 45 on the same sample, a figure tuned on it. The lookup is not
proved to guard anything, so two true repositories went with the nine.

On a sample it was not tuned on (the same day, 5,474 repositories created since 19 October
2026), only 12 had a finding. It was right in 5 of the 8 not written to be vulnerable
(62.5%, Wilson 95% interval 30.6% to 86.3%), and in 9 of all 12. The three wrong ones check
the value against a fixed list in a function this module does not read. That does not clear
the 80% bar a gating finding needs, so the arm reports MEDIUM where a caller's whole query
is HIGH.

The value has to be the parameter itself or an item read from one. A query built into a
variable first, a value copied into a local, and a value changed on the way
(`{name.strip()}`) are not followed.
"""

from __future__ import annotations

import ast
import re
from typing import Iterator

from ._helpers import walk_nodes

#: The methods that run the statement they are given. The receiver's name is not asked:
#: the statement in the first argument already says this is SQL.
_RUNS_SQL = frozenset({"execute", "executemany", "executescript"})
_STATEMENT_RE = re.compile(r"\s*\(?\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|WITH)\s", re.IGNORECASE)
# printf conversions, `%%` included so it is counted out.
_CONVERSION_RE = re.compile(r"%(\(\w{1,64}\))?[#0 +-]{0,4}[\d.*]{0,8}([A-Za-z%])")
_TEXT_TYPES = frozenset({"str", "Any", "AnyStr", "object"})
_TEXT_WORD_RE = re.compile(r"\b(?:str|Any)\b")
_CHECK_NAME_RE = re.compile(
    r"valid|sanit|check|allow|exist|escape|quote|safe|verif|ident|clean|match|ensure|assert|normali[sz]e", re.IGNORECASE
)
#: Calls that raise on anything but the type they build.
_CONVERTS = frozenset({"int", "float", "Decimal", "UUID"})
_CHARACTER_TESTS = frozenset({
    "isdigit", "isdecimal", "isnumeric", "isalnum", "isalpha", "isidentifier",
})
_COPIES = frozenset({"strip", "lstrip", "rstrip", "lower", "upper", "casefold", "replace"})
_MAX_COPIES = 4


def _name_of(func: ast.expr) -> str:
    return func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""


def _root_name(node: ast.expr) -> str | None:
    """The name a value is read from: `x`, `x["k"]`, `x.get("k")`, and up to
    `_MAX_COPIES` string methods on one (`x.strip().lower()`)."""
    copies = 0
    while True:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr != "get":
                copies += 1
                if node.func.attr not in _COPIES or copies > _MAX_COPIES:
                    return None
            node = node.func.value
        else:
            return None


def _takes_text(annotation: ast.expr | None) -> bool:
    """No annotation, or one that names `str` or `Any` anywhere (`str | None`,
    `Annotated[str, Field(...)]`, `"str"`)."""
    if annotation is None:
        return True
    for node in walk_nodes(annotation):
        if isinstance(node, ast.Name) and node.id in _TEXT_TYPES:
            return True
        if isinstance(node, ast.Attribute) and node.attr in _TEXT_TYPES:
            return True
    return (
        isinstance(annotation, ast.Constant) and isinstance(annotation.value, str)
        and _TEXT_WORD_RE.search(annotation.value) is not None
    )


def _handled_names(func_def: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """The names the function binds itself, or checks before or after use: a membership
    test, a character test, a conversion, a call whose name says it checks, or a value
    bound in a query (how a tool looks a table up before it reads it)."""
    handled: set[str] = set()

    def add(node: ast.expr) -> None:
        name = _root_name(node)
        if name is not None:
            handled.add(name)

    own = {id(arg) for arg in _arguments(func_def)}
    for node in walk_nodes(func_def):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            handled.add(node.id)
        elif isinstance(node, ast.arg) and id(node) not in own:
            handled.add(node.arg)
        elif isinstance(node, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops):
            for part in (node.left, *node.comparators):
                add(part)
        elif isinstance(node, ast.Call):
            name = _name_of(node.func)
            if name in _CHARACTER_TESTS and isinstance(node.func, ast.Attribute):
                add(node.func.value)
            elif name in _RUNS_SQL and len(node.args) > 1:
                bound = node.args[1]
                for value in bound.elts if isinstance(bound, (ast.Tuple, ast.List)) else [bound]:
                    add(value)
            elif name in _CONVERTS or _CHECK_NAME_RE.search(name):
                for arg in (*node.args, *(keyword.value for keyword in node.keywords)):
                    add(arg)
    return handled


def _arguments(func_def: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.arg]:
    args = func_def.args
    named = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    return named + [arg for arg in (args.vararg, args.kwarg) if arg is not None]


def _pieces(node: ast.expr) -> Iterator[str | ast.expr]:
    """A string-building expression's parts in order: literal text, and the values
    formatted into it. A value under a format spec (`{n:d}`) is given as an empty text,
    and so is one whose place in the text is not known. A `+` chain is walked with a
    stack, so a crafted one costs its length."""
    stack: list[ast.expr] = [node]
    while stack:
        part = stack.pop()
        if isinstance(part, ast.BinOp) and isinstance(part.op, ast.Add):
            stack.extend((part.right, part.left))
        elif isinstance(part, ast.Constant):
            yield part.value if isinstance(part.value, str) else ""
        elif isinstance(part, ast.JoinedStr):
            for value in part.values:
                if isinstance(value, ast.FormattedValue):
                    yield value.value if value.format_spec is None else ""
                elif isinstance(value, ast.Constant):
                    yield str(value.value)
        elif isinstance(part, ast.BinOp) and isinstance(part.op, ast.Mod):
            yield from _percent_pieces(part)
        elif isinstance(part, ast.Call) and _name_of(part.func) == "format" and isinstance(part.func, ast.Attribute):
            text = part.func.value
            if isinstance(text, ast.Constant) and isinstance(text.value, str):
                # Only the first value's place is known: what follows it is read by name.
                yield text.value.partition("{")[0]
                yield from part.args[:1]
                rest = [*part.args[1:], *(keyword.value for keyword in part.keywords)]
                yield from (value for value in rest if isinstance(value, ast.Name))
        else:
            yield part


def _percent_pieces(node: ast.BinOp) -> Iterator[str | ast.expr]:
    """`"... '%s'" % name`, or a tuple of values: the text and each `%s` value in place.
    Nothing when the conversions and the values do not pair up one to one."""
    if not (isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)):
        return
    text = node.left.value
    values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
    conversions = [m for m in _CONVERSION_RE.finditer(text) if m.group(2) != "%"]
    if len(conversions) != len(values) or any(m.group(1) for m in conversions):
        return
    at = 0
    for match, value in zip(conversions, values):
        yield text[at:match.start()]
        yield value if match.group(2) in "sr" else ""
        at = match.end()
    yield text[at:]


class CallerText:
    """The values of one tool function that hold its caller's text, for `built_into`."""

    def __init__(
        self, func_def: ast.FunctionDef | ast.AsyncFunctionDef, param_names: set[str], dispatcher: bool,
    ) -> None:
        self._func_def = func_def
        self._params = param_names
        self._dispatcher = dispatcher
        self._read: tuple[set[str], set[str]] | None = None

    def _names(self) -> tuple[set[str], set[str]]:
        """`(parameters read as text, parameters an item may be read from)`, worked out
        on the first SQL call. A `call_tool` handler's own parameters are the tool's name
        and the dict of arguments, so only items count there."""
        if self._read is None:
            free = self._params - _handled_names(self._func_def)
            text = {arg.arg for arg in _arguments(self._func_def) if _takes_text(arg.annotation)}
            self._read = (set() if self._dispatcher else free & text, free)
        return self._read

    def built_into(self, call: ast.Call) -> str | None:
        """The parameter whose text `call` formats into the SQL it runs, or None."""
        if not (isinstance(call.func, ast.Attribute) and call.func.attr in _RUNS_SQL and call.args):
            return None
        query = call.args[0]
        # SQLAlchemy's `text(...)` around the statement
        if isinstance(query, ast.Call) and _name_of(query.func) == "text" and query.args:
            query = query.args[0]
        if not isinstance(query, (ast.JoinedStr, ast.BinOp, ast.Call)):
            return None
        quotes = 0
        opened = False
        for piece in _pieces(query):
            if isinstance(piece, str):
                if not opened and not _STATEMENT_RE.match(piece):
                    return None
                opened = True
                quotes += piece.count("'")
                continue
            if not opened:
                return None
            whole, holders = self._names()
            if isinstance(piece, ast.Name):
                if piece.id in whole:
                    return piece.id
            elif quotes % 2 and isinstance(piece, (ast.Subscript, ast.Call)):
                name = _item_holder(piece)
                if name is not None and name in holders:
                    return name
        return None


def _item_holder(node: ast.expr) -> str | None:
    """`arguments` for `arguments["name"]` and `arguments.get("name", ...)`, one read deep."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get":
        node = node.func.value
    elif isinstance(node, ast.Subscript):
        node = node.value
    else:
        return None
    return node.id if isinstance(node, ast.Name) else None


__all__ = ["CallerText"]
