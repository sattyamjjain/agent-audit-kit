"""A regular-expression matcher for custom rules that runs in time linear in its input.

A custom rule's `regex` comes from a rule file, and a rule file can come with the
repository being scanned. Python's `re` backtracks: `(a+)+$` against forty `a`s and
a `!` takes minutes, and patterns with no nested repeat, such as `\\s*\\s*\\s*x`,
still grow with a power of the line's length. A static check cannot tell every slow
pattern from a fast one, so a custom rule's pattern never reaches `re`'s matcher.
It is parsed by `re`'s own parser, so its syntax is Python's, compiled here to a
Thompson automaton, and run as a lazily built DFA: each character of the input is
read once, and a step costs one dictionary lookup once that state and character
have been seen. Whether a pattern matches somewhere in a line is the same question
for an automaton and for a backtracking matcher, so the answers agree with
`re.search` (tests/test_custom_rules_regex.py compares them on random patterns).

What an automaton cannot run is refused when the rule file is loaded
(`UnsupportedPattern`): backreferences, lookahead and lookbehind, atomic groups,
possessive repeats and conditionals. A pattern is at most `MAX_PATTERN_CHARS`
characters, nests at most `MAX_NESTING` groups, and compiles to at most
`MAX_NODES` automaton nodes once its counted repeats (`a{3,9}`) are written out.

Building a DFA state costs time in the size of the automaton, and a crafted pattern
can make every character of a line a new state. That work is charged to a
`Budget`; when the budget runs out the match stops with `BudgetExceeded`, and the
evaluator reports the file as not evaluated rather than wait.

The text handed to `search` is one line: the evaluator splits a value at its line
breaks first, so `^` and `$` are the start and end of that line.
"""

from __future__ import annotations

import importlib
import sys
from typing import Any, Callable

__all__ = [
    "MAX_NESTING",
    "MAX_NODES",
    "MAX_PATTERN_CHARS",
    "Budget",
    "BudgetExceeded",
    "Matcher",
    "UnsupportedPattern",
    "compile_pattern",
]

# `re`'s parser and opcode names. `sre_parse` warns from 3.11, where `re._parser` is
# the same module under a private name.
_NEW_RE = sys.version_info >= (3, 11)
_p: Any = importlib.import_module("re._parser" if _NEW_RE else "sre_parse")
_c: Any = importlib.import_module("re._constants" if _NEW_RE else "sre_constants")

#: The longest pattern a rule may carry.
MAX_PATTERN_CHARS = 512
#: The deepest a pattern's groups may nest.
MAX_NESTING = 32
#: The most automaton nodes a pattern may compile to.
MAX_NODES = 4_000
#: DFA states kept per pattern before the cache is dropped and rebuilt as it is used.
MAX_STATES = 2_000

# Node kinds.
_CHAR, _SPLIT, _ASSERT, _MATCH, _JUMP = range(5)
# What came before the position a state stands at.
_START, _WORD, _NEWLINE, _OTHER = range(4)
# Assertions.
_BEGIN, _BEGIN_STRING, _END, _END_STRING, _BOUNDARY, _NON_BOUNDARY = range(6)

_AT_CODES = {
    "AT_BEGINNING": _BEGIN,
    "AT_BEGINNING_LINE": _BEGIN,
    "AT_BEGINNING_STRING": _BEGIN_STRING,
    "AT_END": _END,
    "AT_END_LINE": _END,
    "AT_END_STRING": _END_STRING,
    "AT_BOUNDARY": _BOUNDARY,
    "AT_NON_BOUNDARY": _NON_BOUNDARY,
}

_REFUSED_OPS = {
    "GROUPREF": "a backreference",
    "GROUPREF_EXISTS": "a conditional group",
    "GROUPREF_IGNORE": "a backreference",
    "ASSERT": "a lookahead or lookbehind",
    "ASSERT_NOT": "a negative lookahead or lookbehind",
    "ATOMIC_GROUP": "an atomic group",
    "POSSESSIVE_REPEAT": "a possessive repeat",
}

#: Whether `\B` matches an empty string, as `re` does from 3.14.
_EMPTY_NON_BOUNDARY = sys.version_info >= (3, 14)

_IGNORECASE = int(_c.SRE_FLAG_IGNORECASE)
_MULTILINE = int(_c.SRE_FLAG_MULTILINE)
_DOTALL = int(_c.SRE_FLAG_DOTALL)
_ASCII = int(_c.SRE_FLAG_ASCII)
_ASCII_SPACE = frozenset(" \t\n\r\f\v")
_ASCII_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


class UnsupportedPattern(ValueError):
    """A pattern a custom rule may not carry, and why."""


class BudgetExceeded(RuntimeError):
    """A match ran out of its `Budget` before it finished."""


class Budget:
    """Work units a match may spend building DFA states, shared with a parent.

    A unit is one automaton node visited while a new state is built; a step through
    a state already built costs nothing. `spend` raises `BudgetExceeded` once this
    budget or its parent's is spent.
    """

    def __init__(self, limit: int, parent: Budget | None = None) -> None:
        self.left = limit
        self.parent = parent

    def spend(self, units: int) -> None:
        self.left -= units
        if self.parent is not None:
            self.parent.spend(units)
        if self.left < 0:
            raise BudgetExceeded("the pattern needed more steps than its budget allows")


def _op_name(op: object) -> str:
    """An opcode's name: `re`'s named constants carry it as `name` on every version."""
    return str(getattr(op, "name", op))


def _nesting(pattern: str) -> int:
    """How deep the pattern's parentheses nest, outside character classes."""
    depth = deepest = 0
    escaped = in_class = False
    for ch in pattern:
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif in_class:
            in_class = ch != "]"
        elif ch == "[":
            in_class = True
        elif ch == "(":
            depth += 1
            deepest = max(deepest, depth)
        elif ch == ")":
            depth = max(depth - 1, 0)
    return deepest


def _is_word(ch: str, ascii_only: bool) -> bool:
    if ascii_only:
        return ch in _ASCII_WORD
    return ch.isalnum() or ch == "_"


def _is_newline(ch: str) -> bool:
    return ch == "\n"


def _category(name: str, ascii_only: bool) -> Callable[[str], bool]:
    negate = "_NOT_" in name
    base = name.replace("CATEGORY_", "").replace("NOT_", "").replace("UNI_", "").replace("LOC_", "")
    test: Callable[[str], bool]
    if base == "DIGIT":
        test = (lambda ch: "0" <= ch <= "9") if ascii_only else (lambda ch: ch.isdecimal())
    elif base == "SPACE":
        test = (lambda ch: ch in _ASCII_SPACE) if ascii_only else (lambda ch: ch.isspace())
    elif base == "WORD":
        test = (lambda ch: ch in _ASCII_WORD) if ascii_only else (lambda ch: ch.isalnum() or ch == "_")
    elif base == "LINEBREAK":
        test = _is_newline
    else:  # pragma: no cover - every category `re` parses is named above
        raise UnsupportedPattern(f"the class {name}")
    if negate:
        return lambda ch: not test(ch)
    return test


def _folds(ch: str) -> tuple[str, ...]:
    """`ch` and its one-character lower and upper case, for a case-insensitive test."""
    out = [ch]
    for other in (ch.lower(), ch.upper()):
        if len(other) == 1 and other not in out:
            out.append(other)
    return tuple(out)


def _class_test(items: list[tuple[Any, Any]], flags: int) -> Callable[[str], bool]:
    """The test a `[...]` class makes of one character."""
    ascii_only = bool(flags & _ASCII)
    negate = False
    singles: set[str] = set()
    ranges: list[tuple[int, int]] = []
    tests: list[Callable[[str], bool]] = []
    for op, av in items:
        name = _op_name(op)
        if name == "NEGATE":
            negate = True
        elif name == "LITERAL":
            singles.add(chr(av))
        elif name == "RANGE":
            ranges.append((int(av[0]), int(av[1])))
        elif name == "CATEGORY":
            tests.append(_category(_op_name(av), ascii_only))
        else:
            raise UnsupportedPattern(f"{name.lower()} inside a character class")
    frozen = frozenset(singles)
    spans = tuple(ranges)
    extra = tuple(tests)

    def base(ch: str) -> bool:
        if ch in frozen:
            return True
        code = ord(ch)
        for lo, hi in spans:
            if lo <= code <= hi:
                return True
        return any(t(ch) for t in extra)

    if flags & _IGNORECASE:
        def folded(ch: str) -> bool:
            return any(base(c) for c in _folds(ch))
        test = folded
    else:
        test = base
    if negate:
        return lambda ch: not test(ch)
    return test


def _literal_test(code: int, flags: int, negate: bool) -> Callable[[str], bool]:
    want = chr(code)
    if flags & _IGNORECASE:
        forms = frozenset(_folds(want))

        def test(ch: str) -> bool:
            return any(c in forms for c in _folds(ch))
    else:
        def test(ch: str) -> bool:
            return ch == want
    if negate:
        return lambda ch: not test(ch)
    return test


class _Program:
    """A Thompson automaton in parallel lists: node `i` is `kind[i]` with `arg[i]`,
    its next node `out1[i]` and, for a split, its other branch `out2[i]`."""

    def __init__(self) -> None:
        self.kind: list[int] = []
        self.arg: list[Any] = []
        self.out1: list[int] = []
        self.out2: list[int] = []

    def add(self, kind: int, arg: Any = None, out1: int = -1, out2: int = -1) -> int:
        if len(self.kind) >= MAX_NODES:
            raise UnsupportedPattern(
                f"the pattern compiles to more than {MAX_NODES:,} automaton nodes; write its counted "
                "repeats with smaller counts"
            )
        self.kind.append(kind)
        self.arg.append(arg)
        self.out1.append(out1)
        self.out2.append(out2)
        return len(self.kind) - 1

    def sequence(self, items: Any, nxt: int, flags: int) -> int:
        start = nxt
        for item in reversed(list(items)):
            start = self.item(item, start, flags)
        return start

    def item(self, item: tuple[Any, Any], nxt: int, flags: int) -> int:
        op, av = item
        name = _op_name(op)
        if name in _REFUSED_OPS:
            raise UnsupportedPattern(f"{_REFUSED_OPS[name]}, which needs a backtracking matcher")
        if name == "LITERAL":
            return self.add(_CHAR, _literal_test(int(av), flags, False), nxt)
        if name == "NOT_LITERAL":
            return self.add(_CHAR, _literal_test(int(av), flags, True), nxt)
        if name == "ANY":
            dotall = bool(flags & _DOTALL)
            return self.add(_CHAR, (lambda ch: True) if dotall else (lambda ch: ch != "\n"), nxt)
        if name == "IN":
            return self.add(_CHAR, _class_test(list(av), flags), nxt)
        if name == "AT":
            code = _AT_CODES.get(_op_name(av))
            if code is None:  # pragma: no cover - every anchor `re` parses is named above
                raise UnsupportedPattern(f"the anchor {_op_name(av)}")
            return self.add(_ASSERT, code, nxt)
        if name == "BRANCH":
            starts = [self.sequence(alt, nxt, flags) for alt in av[1]]
            start = starts[-1]
            for other in reversed(starts[:-1]):
                start = self.add(_SPLIT, None, other, start)
            return start
        if name == "SUBPATTERN":
            _group, add_flags, del_flags, body = av
            return self.sequence(body, nxt, (flags | int(add_flags or 0)) & ~int(del_flags or 0))
        if name in ("MAX_REPEAT", "MIN_REPEAT"):
            return self.repeat(int(av[0]), av[1], av[2], nxt, flags)
        raise UnsupportedPattern(f"{name.lower()}, which this matcher does not run")

    def repeat(self, low: int, high: Any, body: Any, nxt: int, flags: int) -> int:
        """`body` at least `low` times and at most `high` (`MAXREPEAT`: no bound).

        Lazy and greedy repeats are the same here: they differ in which match a
        backtracking matcher returns, not in whether one exists.
        """
        if high == _c.MAXREPEAT:
            loop = self.add(_SPLIT, None, -1, nxt)
            self.out1[loop] = self.sequence(body, loop, flags)
            start = loop
        else:
            start = nxt
            for _ in range(int(high) - low):
                start = self.add(_SPLIT, None, self.sequence(body, start, flags), nxt)
        for _ in range(low):
            start = self.sequence(body, start, flags)
        return start


class _State:
    """A DFA state: the automaton nodes a position reaches, and what came before it."""

    __slots__ = ("nodes", "prev", "trans", "at_end")

    def __init__(self, nodes: frozenset[int], prev: int) -> None:
        self.nodes = nodes
        self.prev = prev
        #: char -> the next state, or `_MATCHED` when a match ends before that char.
        self.trans: dict[str, Any] = {}
        #: Whether a match ends at the end of the text, once asked.
        self.at_end: bool | None = None


_MATCHED = object()


class Matcher:
    """One compiled pattern: `search(line, budget)` says whether it matches in `line`."""

    def __init__(self, pattern: str) -> None:
        if len(pattern) > MAX_PATTERN_CHARS:
            raise UnsupportedPattern(f"longer than {MAX_PATTERN_CHARS} characters")
        if _nesting(pattern) > MAX_NESTING:
            raise UnsupportedPattern(f"groups nested deeper than {MAX_NESTING} levels")
        try:
            parsed = _p.parse(pattern, 0)
        except (RecursionError, OverflowError) as exc:
            raise UnsupportedPattern(f"it does not parse ({type(exc).__name__})") from None
        except Exception as exc:  # re.error, PatternError: a syntax error in the rule
            raise UnsupportedPattern(f"it is not a valid regular expression: {exc}") from None
        flags = int(parsed.state.flags)
        program = _Program()
        accept = program.add(_MATCH)
        try:
            self._start = program.sequence(parsed, accept, flags)
        except RecursionError:
            raise UnsupportedPattern(f"groups nested deeper than {MAX_NESTING} levels") from None
        self.pattern = pattern
        self._program = program
        self._ascii = bool(flags & _ASCII)
        self._multiline = bool(flags & _MULTILINE)
        self._states: dict[tuple[frozenset[int], int], _State] = {}
        self._initial = self._state(frozenset({self._start}), _START)

    @property
    def size(self) -> int:
        """How many automaton nodes the pattern compiled to."""
        return len(self._program.kind)

    def _state(self, nodes: frozenset[int], prev: int) -> _State:
        key = (nodes, prev)
        found = self._states.get(key)
        if found is not None:
            return found
        if len(self._states) >= MAX_STATES:
            # Drop the cache and rebuild what the input needs from here on: memory
            # stays bounded, and the work of rebuilding is charged to the budget.
            for old in self._states.values():
                old.trans.clear()
            initial = self._initial
            self._states = {(initial.nodes, initial.prev): initial}
            found = self._states.get(key)
            if found is not None:
                return found
        found = _State(nodes, prev)
        self._states[key] = found
        return found

    def _class_of(self, ch: str) -> int:
        if _is_word(ch, self._ascii):
            return _WORD
        return _NEWLINE if ch == "\n" else _OTHER

    def _holds(self, code: int, prev: int, nxt: str | None) -> bool:
        if code == _BEGIN:
            return prev == _START or (self._multiline and prev == _NEWLINE)
        if code == _BEGIN_STRING:
            return prev == _START
        if code == _END:
            return nxt is None or (self._multiline and nxt == "\n")
        if code == _END_STRING:
            return nxt is None
        if prev == _START and nxt is None:
            # `re` finds no word boundary in an empty string, and a non-boundary there
            # only from 3.14.
            return code == _NON_BOUNDARY and _EMPTY_NON_BOUNDARY
        after = nxt is not None and _is_word(nxt, self._ascii)
        if code == _BOUNDARY:
            return (prev == _WORD) != after
        return (prev == _WORD) == after

    def _closure(self, state: _State, nxt: str | None, budget: Budget) -> list[int] | None:
        """The character nodes `state` reaches before reading `nxt` (None: the end),
        or None when a match ends there."""
        kind, out1, out2, arg = self._program.kind, self._program.out1, self._program.out2, self._program.arg
        seen: set[int] = set()
        stack = list(state.nodes)
        found: list[int] = []
        matched = False
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            k = kind[node]
            if k == _CHAR:
                found.append(node)
            elif k == _SPLIT:
                stack.append(out2[node])
                stack.append(out1[node])
            elif k == _ASSERT:
                if self._holds(arg[node], state.prev, nxt):
                    stack.append(out1[node])
            elif k == _MATCH:
                matched = True
                break
            else:
                stack.append(out1[node])
        budget.spend(len(seen) + 1)
        return None if matched else found

    def _step(self, state: _State, ch: str, budget: Budget) -> Any:
        reached = self._closure(state, ch, budget)
        if reached is None:
            state.trans[ch] = _MATCHED
            return _MATCHED
        program = self._program
        nodes = {program.out1[node] for node in reached if program.arg[node](ch)}
        nodes.add(self._start)
        budget.spend(len(reached))
        target = self._state(frozenset(nodes), self._class_of(ch))
        state.trans[ch] = target
        return target

    def search(self, line: str, budget: Budget) -> bool:
        """Whether the pattern matches somewhere in `line`, as `re.search` would.

        Raises:
            BudgetExceeded: building the states the line needs cost more than `budget`.
        """
        state = self._initial
        for ch in line:
            target = state.trans.get(ch)
            if target is None:
                target = self._step(state, ch, budget)
            if target is _MATCHED:
                return True
            state = target
        if state.at_end is None:
            state.at_end = self._closure(state, None, budget) is None
        return state.at_end


def compile_pattern(pattern: str) -> Matcher:
    """`Matcher(pattern)`; raises `UnsupportedPattern` with the reason a rule file reports."""
    return Matcher(pattern)
