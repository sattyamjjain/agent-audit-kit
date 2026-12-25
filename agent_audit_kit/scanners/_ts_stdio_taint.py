"""Tree-sitter source-to-sink taint for AAK-MCP-STDIO-CMD-INJ-002 (#22).

The regex detector decides on *proximity*: a `new StdioClientTransport({...})`
counts as tainted when a network-controlled marker appears anywhere in the
preceding 1024 characters. That over-fires when an unrelated source happens to
sit nearby, and under-fires when a real source reaches the sink through a
variable or helper further away than the window.

This replaces the decision — for this one rule — with reachability over a real
parse. What the rule *reports* is unchanged: same rule_id, severity and
framework mappings. Only how it decides moved.

The grammar and the tree walk come from the shared engine in `_taint/`, which
decides AAK-TAINT-001 to -005 for TypeScript and JavaScript tool handlers. This
rule keeps its own model below: its sources are a web request, a fetch result
and parsed JSON rather than tool parameters, and #2's
differential test holds its findings to the ones the 0.6.39 recursion gave.

Deliberately optional. `tree_sitter` and `tree_sitter_typescript` are lazy
imported and never required: when the grammar is unavailable `available()`
returns False and the caller keeps its proximity behaviour, so the package stays
installable with no new hard dependency and offline with no download. The
`taint` extra's floor is py-tree-sitter 0.23, the first release whose
`Language` takes the capsule tree-sitter-typescript 0.23 returns: 0.21 wants
`Language(ptr, name)`, and 0.22 takes only the int pointer the 0.21 grammar
returned, so beside the current grammar either one made `_load()` return None,
and the scanner fell back to proximity in silence on an install that asked
for data flow. On Python 3.10 and later the floor is 0.25, which the extra's
ABI 15 grammars for the other languages need.

Scope is the slice #22 defines and nothing wider:

  sources  req.body / req.query / req.params (and `request.` forms),
           an awaited fetch(...) result, JSON.parse(...); a process.env
           read only in a file that writes process.env (see `_ENV_READ_RE`)
  sink     the `command` / `args` properties of a
           `new StdioClientTransport({...})`, the one transport that starts a
           process. `new StdioServerTransport()` is not a sink: it reads and
           writes the running process's own stdin and stdout. Through 0.7.16
           both were, and the pattern fallback reported a server's
           `connect(new StdioServerTransport())` whenever a source sat in
           the 1,024 characters before it.
  flow     assignment, object destructuring, member access on a tainted base,
           template literals, and single-hop helper returns

The names an expression reads are the ones its code writes (`_names`): a word
in a string or a comment, or a property name after a dot, once read as a
variable of that name, joined unrelated values. `'mcp-<name>-harness-'` reached
whatever the file bound to `<name>`, and `import.meta.url` every `url` binding
in the file.

Everything else in the epic — other TS sinks, Rust, Go — stays out.

How it decides, and what that costs. An expression's text is tainted when it
names a source, or when, through the identifiers and calls written in it, it
reaches a source within six steps: a step is from an identifier to a value
assigned to it (a declaration, an assignment, or the value of a destructuring
pattern that binds it), or from a call to an expression a function of that
name returns (its own returns and those of the functions written inside it).
Through 0.6.39 that was a recursion that re-derived every name each time it was
met, with no memo, so its cost grew as the fan-out to the sixth power: a
7,400-character file of seven `const` levels, each name reading the twelve
below, took 4.5 s, and one twice as wide would take minutes. It is now a
shortest-path search, one forward pass from every transport's `command` and
`args` that marks what lies within six steps, then one backward pass from the
sources among those, so each expression, name and function is read once. Each
transport gets the answer the recursion gave, and a differential test holds it
to that; the values of every transport are searched together, where the
recursion stopped at the first tainted one, and the line reported is the same.

Two more costs went with it. The walk read every named function's whole body
again for its returns, and every destructuring pattern again for its names, so
n nested functions or patterns cost n squared or worse (4,000 functions in
134 KB took 17 s, 2,000 patterns in 73 KB 20 s); it now walks the file once,
carrying the function and the patterns it is inside. And the text of a value
holds the text of every value nested in it, so a file of n nested declarations
held n squared characters: 405 KB of them held 3.3 GB. Values are kept as
offsets and read only when the search reaches them, and what the walk and the
search read, together, is capped at `_READ_FACTOR` times the file's size, or
`_READ_FLOOR` bytes if that is more. A file over it raises `TooMuchText`, and
the caller refuses it (`_helpers.refuse`), so the scan says it did not judge
that file rather than staying quiet or taking minutes on it. Ordinary code
reads its expressions once or twice over: real bundles of 220 to 350 KB held
0.3 to 1.8 times their size in such text.
"""

from __future__ import annotations

import functools
import re
from collections import deque
from typing import Any, Iterable, Iterator

from ._helpers import (
    _JS_CODE_SPECIAL_RE,
    _JS_IDENT_CHARS,
    _JS_OPERAND,
    _JS_TEMPLATE_SPECIAL_RE,
    _js_regex_allowed,
    _js_skip_quoted,
    _js_skip_regex,
)
from ._taint import _ts as _shared
from ._taint._core import walk as _shared_walk

_SINK_CTORS = ("StdioClientTransport",)
# A constructor whose text is longer than every sink name is never decoded: a
# `new` whose constructor holds another `new` held the text of every one inside.
_SINK_CTOR_BYTES = frozenset(len(name.encode()) for name in _SINK_CTORS)
_SINK_PROPS = ("command", "args")

# Roots whose members are caller-controlled.
_TAINT_ROOTS = ("req", "request", "ctx", "context")
_TAINT_MEMBERS = ("body", "query", "params", "headers")

_MAX_DEPTH = 6
_FAR = _MAX_DEPTH + 1

# One search for every source form. It matches wherever any one of the separate
# searches it replaced matched (`\broot\.member\b` for each pair, then the
# JSON.parse, fetch and axios forms), and reads the text once instead of
# nineteen times.
_SOURCE_RE = re.compile(
    rf"\b(?:{'|'.join(_TAINT_ROOTS)})\.(?:{'|'.join(_TAINT_MEMBERS)})\b"
    r"|\bJSON\.parse\s*\("
    r"|\bawait\s+fetch\s*\("
    r"|\bawait\s+axios\s*\."
)
# A `process.env` read is not a source: whoever deploys or runs the program
# sets the environment, not a request, and a command read from it is most
# often the path to a binary built or installed beside it. The environment is
# one more binding instead: a read steps to every value the file writes into
# it (`process.env.X = v`, `process.env["X"] ??= v`, `Object.assign(process.env,
# v)`), so a handler that stores a request value there and a transport that
# reads it back are still one flow, one step long.
_ENV_READ_RE = re.compile(r"\bprocess\.env\b")
_ENV = b"process.env"
_ASSIGNMENTS = ("assignment_expression", "augmented_assignment_expression")
# A name in code: a spread (skipped), a property after a dot (group 2 set), a
# name, each a call when `(` follows (group 4); or a number, skipped whole so
# that `0x1f` is not read as `x1f`.
_NAME_RE = re.compile(r"(\.\.\.)|(\.\s*)?([A-Za-z_$][\w$]*)(\s*\()?|\d[\w$]*")

_FUNCTIONS = ("function_declaration", "method_definition", "function_expression")
_BOUND_NAMES = ("shorthand_property_identifier_pattern", "identifier")

# What one file may cost the walk and the search, in bytes of its text read.
_READ_FACTOR = 16
_READ_FLOOR = 1_000_000


class TooMuchText(Exception):
    """The file's expressions nest too deeply to read within the cap."""


@functools.lru_cache(maxsize=1)
def _load() -> Any | None:
    """Build the TS parser once, or return None when the grammar is absent."""
    return _shared.load_parser("typescript")


def available() -> bool:
    """True when the tree-sitter TS grammar can be used."""
    return _load() is not None


def _walk(node: Any) -> Iterator[Any]:
    """Every node under `node`, itself first, in document order. Iterative: a
    `yield from` per level took a deeply nested file past the recursion limit
    (`[taint]` installs only), and the scanner down with it."""
    return _shared_walk(node)


def _code(text: str) -> str:
    """The code of an expression's text, with every comment, quoted string,
    template literal's text and regex literal cut out and a space in its place.

    The code in each `${...}` stays, nested templates included. A regex is told
    from a division by the token before the `/`, as `_helpers.blank_js_comments`
    tells them (its helpers are reused here), so a slash after any `}` divides:
    a block's brace and an object's are the same token. A quoted string ends at
    an unescaped newline. Linear: every search resumes where the last stopped.
    """
    n = len(text)
    pieces: list[str] = []
    depths: list[int] = []  # brace depth inside each open `${ ... }`
    in_template = False
    prev, word = "", ""
    code_start = i = 0
    while i < n:
        if in_template:
            m = _JS_TEMPLATE_SPECIAL_RE.search(text, i)
            if m is None:
                return " ".join(pieces)
            at, c = m.start(), m.group()
            if c == "\\":
                i = at + 2
            elif c == "`":
                in_template, i = False, at + 1
                code_start, prev, word = i, _JS_OPERAND, ""
            elif text.startswith("${", at):
                depths.append(0)
                in_template, i = False, at + 2
                code_start, prev, word = i, "{", ""
            else:
                i = at + 1
            continue
        m = _JS_CODE_SPECIAL_RE.search(text, i)
        at = n if m is None else m.start()
        k = at - 1
        while k >= i and text[k].isspace():
            k -= 1
        if k >= i:
            prev, word = text[k], ""
            if prev in _JS_IDENT_CHARS:
                start = k
                while start > i and text[start - 1] in _JS_IDENT_CHARS:
                    start -= 1
                word = text[start:k + 1]
            elif prev in "+-" and k > i and text[k - 1] == prev:
                prev = _JS_OPERAND  # postfix `n++` / `n--`: a slash after it divides
        if m is None:
            break
        c = m.group()
        cut = -1
        if c == "/":
            nxt = text[at + 1] if at + 1 < n else ""
            if nxt == "/":
                cut = text.find("\n", at)
                cut = n if cut == -1 else cut
            elif nxt == "*":
                cut = text.find("*/", at + 2)
                cut = n if cut == -1 else cut + 2
            elif _js_regex_allowed(prev, word):
                end = _js_skip_regex(text, at)
                # A newline before the closing `/`: a division after all.
                if end < n and text[end] == "\n":
                    i = end
                else:
                    cut = end
                prev, word = _JS_OPERAND, ""
            else:
                i = at + 1
                prev, word = "/", ""
        elif c in "'\"":
            cut = _js_skip_quoted(text, at)
            prev, word = _JS_OPERAND, ""
        elif c == "`":
            pieces.append(text[code_start:at])
            in_template, i = True, at + 1
        elif c == "{":
            if depths:
                depths[-1] += 1
            i = at + 1
            prev, word = "{", ""
        else:  # "}"
            if depths and depths[-1] == 0:
                depths.pop()
                pieces.append(text[code_start:at])
                in_template = True
            elif depths:
                depths[-1] -= 1
            i = at + 1
            prev, word = "}", ""
        if cut >= 0:
            pieces.append(text[code_start:at])
            code_start = i = cut
    if not in_template:
        pieces.append(text[code_start:])
    return " ".join(pieces)


def _names(text: str) -> tuple[list[str], list[str]]:
    """The calls and the variables an expression's text names, each once, in order.

    Only code names one (`_code`): a word in a string, a template's text, a regex
    or a comment does not, so `mkdtemp('mcp-server-')` names no variable
    `server`. A property after a dot is not a variable either: `import.meta.url`
    does not read a `url` the file binds, though `obj.build()` still calls
    `build`, so a method a class defines is followed. A spread (`...args`)
    names `args`.
    """
    calls: dict[str, None] = {}
    variables: dict[str, None] = {}
    for m in _NAME_RE.finditer(_code(text)):
        name = m.group(3)
        if name is None:
            continue
        if m.group(4) is not None:
            calls[name] = None
        if m.group(2) is None:
            variables[name] = None
    return list(calls), list(variables)


def _is_taint_source(expr: str) -> bool:
    """Does this expression text name a caller-controlled source directly?"""
    return _SOURCE_RE.search(expr) is not None


class _Transport:
    """One `new StdioClientTransport(...)` and what it reads."""

    __slots__ = ("line", "outer", "members", "options")

    def __init__(self, line: int, outer: int, options: list[str]) -> None:
        self.line = line
        # The transport whose arguments hold this one, or -1.
        self.outer = outer
        # Texts of `command` / `args` values in the arguments, nested ones too.
        self.members: list[str] = []
        # `new StdioClientTransport(opts)`: identifiers passed whole.
        self.options = options


class _Model:
    """A file's bindings, named functions and transports, from one walk.

    Values and returns are kept as byte offsets and decoded only when the
    search reaches them. A name bound by a destructuring pattern points at the
    pattern, and the pattern at its value and at the pattern it sits inside,
    so a name nested n patterns deep costs one entry, not n. A named function
    keeps its own returns and the named functions written in it, which stand
    for the returns of its whole body.
    """

    def __init__(self, root: Any, src: bytes) -> None:
        self.src = src
        self.allowance = max(_READ_FLOOR, _READ_FACTOR * len(src))
        # identifier -> offsets of the values assigned to it
        self.assign: dict[str, list[tuple[int, int]]] = {}
        # identifier -> the destructuring patterns that bind it
        self.bound_in: dict[str, list[int]] = {}
        self.pattern_value: list[tuple[int, int]] = []
        self.pattern_outer: list[int] = []
        # function name -> its functions; per function, its own returns and the
        # named functions directly inside it
        self.functions: dict[str, list[int]] = {}
        self.fn_returns: list[list[tuple[int, int]]] = []
        self.fn_inner: list[list[int]] = []
        self.transports: list[_Transport] = []
        # values the file writes into `process.env`
        self.env_writes: list[tuple[int, int]] = []
        self._collect(root)

    def _text(self, start: int, end: int) -> str:
        self.allowance -= end - start
        if self.allowance < 0:
            raise TooMuchText(
                f"TypeScript expressions nested too deeply for the data-flow check to read "
                f"(more than {_READ_FACTOR} times the file's size, or {_READ_FLOOR:,} bytes)"
            )
        return self.src[start:end].decode("utf-8", errors="replace")

    def _read(self, node: Any) -> str:
        return self._text(node.start_byte, node.end_byte)

    def _is_env(self, node: Any | None) -> bool:
        """Is `node` the expression `process.env`? Its length is checked before
        its text is read, so a long object costs nothing."""
        return (
            node is not None
            and node.end_byte - node.start_byte == len(_ENV)
            and self.src[node.start_byte:node.end_byte] == _ENV
        )

    def _collect(self, root: Any) -> None:
        # (node, enclosing named function, innermost pattern whose names it is
        # among, innermost transport whose arguments hold it); -1 for none.
        stack: list[tuple[Any, int, int, int]] = [(root, -1, -1, -1)]
        while stack:
            node, fn, pattern, transport = stack.pop()
            kind = node.type
            children = node.children
            inner_fn = fn
            # The one child, by its offsets, that opens a pattern or a transport.
            opened = (-1, -1)
            opened_pattern, opened_transport = pattern, transport
            if kind == "variable_declarator":
                name_node = node.child_by_field_name("name")
                value_node = node.child_by_field_name("value")
                if name_node is not None and value_node is not None:
                    value = (value_node.start_byte, value_node.end_byte)
                    if name_node.type == "identifier":
                        self.assign.setdefault(self._read(name_node), []).append(value)
                    else:
                        # `const { command, args } = body;`: every name in the
                        # pattern takes the value, as do the names in any
                        # pattern inside it.
                        opened = (name_node.start_byte, name_node.end_byte)
                        opened_pattern = len(self.pattern_value)
                        self.pattern_value.append(value)
                        self.pattern_outer.append(pattern)
            elif kind in _ASSIGNMENTS:
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is None or right is None:
                    pass
                elif kind == "assignment_expression" and left.type == "identifier":
                    self.assign.setdefault(self._read(left), []).append((right.start_byte, right.end_byte))
                elif left.type in ("member_expression", "subscript_expression") and self._is_env(
                    left.child_by_field_name("object")
                ):
                    self.env_writes.append((right.start_byte, right.end_byte))
            elif kind == "call_expression":
                self._env_assign_call(node)
            elif kind in _FUNCTIONS:
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    inner_fn = len(self.fn_returns)
                    self.fn_returns.append([])
                    self.fn_inner.append([])
                    self.functions.setdefault(self._read(name_node), []).append(inner_fn)
                    if fn >= 0:
                        self.fn_inner[fn].append(inner_fn)
            elif kind == "return_statement":
                if fn >= 0:
                    self.fn_returns[fn].extend(
                        (child.start_byte, child.end_byte)
                        for child in children
                        if child.type not in ("return", ";")
                    )
            elif kind == "new_expression":
                args = self._transport_arguments(node, transport)
                if args is not None:
                    opened = (args.start_byte, args.end_byte)
                    opened_transport = len(self.transports) - 1
            elif kind == "pair" and transport >= 0:
                key = node.child_by_field_name("key")
                value_node = node.child_by_field_name("value")
                if key is not None and value_node is not None and self._read(key).strip("\"'") in _SINK_PROPS:
                    self.transports[transport].members.append(self._read(value_node))
            elif kind == "shorthand_property_identifier" and transport >= 0:
                # `{ command, args }`, the natural way to write the sink when the
                # value came from destructuring, one of the flows this rule covers.
                name = self._read(node)
                if name in _SINK_PROPS:
                    self.transports[transport].members.append(name)
            if pattern >= 0 and kind in _BOUND_NAMES:
                self.bound_in.setdefault(self._read(node), []).append(pattern)
            for child in reversed(children):
                if child.start_byte == opened[0] and child.end_byte == opened[1]:
                    stack.append((child, inner_fn, opened_pattern, opened_transport))
                else:
                    stack.append((child, inner_fn, pattern, transport))

    def _env_assign_call(self, node: Any) -> None:
        """Record what `Object.assign(process.env, ...)` writes into the environment."""
        func = node.child_by_field_name("function")
        if func is None or func.type != "member_expression" or not self._is_object_assign(func):
            return
        args = node.child_by_field_name("arguments")
        values = [child for child in args.children if child.is_named] if args is not None else []
        if values and self._is_env(values[0]):
            self.env_writes.extend((value.start_byte, value.end_byte) for value in values[1:])

    def _is_object_assign(self, func: Any) -> bool:
        return func.end_byte - func.start_byte == len(b"Object.assign") and (
            self.src[func.start_byte:func.end_byte] == b"Object.assign"
        )

    def _transport_arguments(self, node: Any, outer: int) -> Any | None:
        """Record `node` when it builds a transport, and return its arguments."""
        ctor = node.child_by_field_name("constructor")
        if ctor is None or ctor.end_byte - ctor.start_byte not in _SINK_CTOR_BYTES:
            return None
        if self._read(ctor) not in _SINK_CTORS:
            return None
        args = node.child_by_field_name("arguments")
        if args is None:
            return None
        # `new StdioClientTransport(opts)`: the options object itself may be a
        # tainted variable rather than an inline literal.
        options = [self._read(child) for child in args.children if child.type == "identifier"]
        self.transports.append(_Transport(int(node.start_point[0]) + 1, outer, options))
        return args

    def _edges(self, node: Any) -> Iterator[tuple[Any, int]]:
        """The steps out of `node`: (next node, 1 for a step, 0 for a link).

        An expression is its text; ("i", name) an identifier, ("c", name) a
        call, ("p", n) a pattern, ("f", n) a named function and ("e", 0) the
        environment. Only a step from a name, a function or the environment to
        an expression counts towards the six.
        """
        if isinstance(node, str):
            calls, variables = _names(node)
            for name in calls:
                yield ("c", name), 0
            for name in variables:
                yield ("i", name), 0
            if self.env_writes and _ENV_READ_RE.search(node):
                yield ("e", 0), 0
            return
        kind, ref = node
        if kind == "e":
            for start, end in self.env_writes:
                yield self._text(start, end), 1
        elif kind == "i":
            for start, end in self.assign.get(ref, ()):
                yield self._text(start, end), 1
            for pattern in self.bound_in.get(ref, ()):
                yield ("p", pattern), 0
        elif kind == "p":
            yield self._text(*self.pattern_value[ref]), 1
            outer = self.pattern_outer[ref]
            if outer >= 0:
                yield ("p", outer), 0
        elif kind == "c":
            for fn in self.functions.get(ref, ()):
                yield ("f", fn), 0
        else:
            for start, end in self.fn_returns[ref]:
                yield self._text(start, end), 1
            for inner in self.fn_inner[ref]:
                yield ("f", inner), 0

    def tainted(self, queries: Iterable[str]) -> set[str]:
        """The queries that reach a source within six steps.

        The recursion this replaced skipped a value whose text was only the name
        being followed (`x = x`); that step leads back to the name it came
        from, one step longer, so it never shortens a path, and it is kept.
        """
        asked = list(dict.fromkeys(queries))
        ahead: dict[Any, int] = dict.fromkeys(asked, 0)
        todo: deque[tuple[int, Any]] = deque((0, query) for query in asked)
        # Forward: every node within six steps of a query, and the edges
        # between them. A source ends a path, so nothing after it is followed.
        back: dict[Any, list[tuple[Any, int]]] = {}
        sources: list[str] = []
        while todo:
            hops, node = todo.popleft()
            if hops != ahead[node]:
                continue
            if isinstance(node, str) and _SOURCE_RE.search(node):
                sources.append(node)
                continue
            if hops == _MAX_DEPTH:
                continue
            for succ, weight in self._edges(node):
                back.setdefault(succ, []).append((node, weight))
                reach = hops + weight
                if reach < ahead.get(succ, _FAR):
                    ahead[succ] = reach
                    if weight:
                        todo.append((reach, succ))
                    else:
                        todo.appendleft((reach, succ))
        # Backward: steps to the nearest source, over those edges alone.
        near: dict[Any, int] = dict.fromkeys(sources, 0)
        todo.extend((0, source) for source in sources)
        while todo:
            hops, node = todo.popleft()
            if hops != near[node]:
                continue
            for pred, weight in back.get(node, ()):
                reach = hops + weight
                if reach <= _MAX_DEPTH and reach < near.get(pred, _FAR):
                    near[pred] = reach
                    if weight:
                        todo.append((reach, pred))
                    else:
                        todo.appendleft((reach, pred))
        return {query for query in asked if query in near}


def find_tainted_sink(source: str) -> int | None:
    """Line of the first StdioTransport whose command/args derive from input.

    Returns None when nothing reaches a sink, or when the grammar is absent —
    the caller distinguishes those with `available()`. Raises `TooMuchText`
    when the file's expressions nest past what the check reads.
    """
    if not any(ctor in source for ctor in _SINK_CTORS):
        return None
    parser = _load()
    if parser is None:
        return None
    src = source.encode("utf-8", errors="replace")
    try:
        tree = parser.parse(src)
    except Exception:
        return None

    model = _Model(tree.root_node, src)
    transports = model.transports
    if not transports:
        return None
    tainted = model.tainted(
        query for transport in transports for query in (*transport.members, *transport.options)
    )
    # A transport's arguments hold the members of every transport inside them,
    # and a transport comes before the ones inside it.
    hot = [any(member in tainted for member in transport.members) for transport in transports]
    for index in range(len(transports) - 1, -1, -1):
        outer = transports[index].outer
        if hot[index] and outer >= 0:
            hot[outer] = True
    for transport, members_hot in zip(transports, hot):
        if members_hot or any(option in tainted for option in transport.options):
            return transport.line
    return None
