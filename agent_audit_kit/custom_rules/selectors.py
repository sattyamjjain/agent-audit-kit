"""The match language of a custom rule: selectors, leaf operators and combinators.

A selector names values in a target's document: `command`, `args[0]`, `args[*]`
(each item of a list), `env.*` (each value of a map), `env.@keys` (each key of a
map) and `frontmatter["allowed-tools"]` (a key that is not a plain name). A leaf
applies one operator to what its selector names; `all`, `any` and `not` combine
leaves. Nothing in a rule runs code: a selector only reads the document, and a
`regex` runs on the linear-time matcher in `regex.py`.

A leaf is false when its selector names nothing, for every operator but
`exists: false`; over several values (a wildcard) it is true when any value passes,
or every value with `quantifier: all`. A string value holding line breaks is
matched line by line by `regex` and `not-regex`, each line cut at
`model.LINE_CHARS` characters.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterator, Mapping, Sequence, Union

from agent_audit_kit.custom_rules.model import LINE_CHARS, MESSAGE_VALUE_CHARS
from agent_audit_kit.custom_rules.regex import Budget, Matcher
from agent_audit_kit.scanners._helpers import linear_find

__all__ = [
    "MAX_SELECTOR_STEPS",
    "MAX_VALUES",
    "OPERATORS",
    "AllOf",
    "AnyOf",
    "Condition",
    "Leaf",
    "Message",
    "NotOf",
    "Selector",
    "SelectorError",
    "leaves",
    "parse_message",
    "parse_selector",
    "text_lines",
]

#: The leaf operators, each with the operand type it takes.
OPERATORS: tuple[str, ...] = (
    "equals", "not-equals", "in", "regex", "not-regex", "startswith", "endswith", "contains", "exists",
)
#: The most steps a selector may take, and the most values one selector reads.
MAX_SELECTOR_STEPS = 32
MAX_VALUES = 10_000

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_INDEX = re.compile(r"-?[0-9]{1,9}")


class SelectorError(ValueError):
    """A selector or message that does not parse."""


@dataclass(frozen=True)
class Selector:
    """A parsed selector: `steps` are `(kind, arg)` with kind `key`, `index`,
    `each` (`[*]`), `values` (`.*`) or `keys` (`.@keys`)."""

    text: str
    steps: tuple[tuple[str, Any], ...]

    @property
    def field(self) -> str:
        """The document field the selector starts from."""
        return str(self.steps[0][1])

    @property
    def wildcard(self) -> bool:
        return any(kind in ("each", "values", "keys") for kind, _arg in self.steps)

    def values(self, document: Mapping[str, Any]) -> list[Any]:
        """What the selector names in `document`, at most `MAX_VALUES` of them."""
        current: list[Any] = [document]
        for kind, arg in self.steps:
            following: list[Any] = []
            for value in current:
                if kind == "key":
                    if isinstance(value, dict) and arg in value:
                        following.append(value[arg])
                elif kind == "index":
                    if isinstance(value, list) and -len(value) <= arg < len(value):
                        following.append(value[arg])
                elif kind == "each":
                    if isinstance(value, list):
                        following.extend(value[: MAX_VALUES - len(following)])
                elif kind == "values":
                    if isinstance(value, dict):
                        following.extend(list(value.values())[: MAX_VALUES - len(following)])
                elif isinstance(value, dict):
                    following.extend(str(k) for k in list(value)[: MAX_VALUES - len(following)])
                if len(following) >= MAX_VALUES:
                    break
            current = following
            if not current:
                break
        return current


def _bracket(text: str, pos: int) -> tuple[tuple[str, Any], int]:
    """The `[...]` step at `pos` and the position after it."""
    if text.startswith("[*]", pos):
        return ("each", None), pos + 3
    quote = text[pos + 1] if pos + 1 < len(text) else ""
    if quote in ("'", '"'):
        end = text.find(quote, pos + 2)
        if end < 0 or not text.startswith("]", end + 1):
            raise SelectorError(f"{text!r}: a quoted key opened at character {pos + 1} is not closed with {quote}]")
        return ("key", text[pos + 2:end]), end + 2
    match = _INDEX.match(text, pos + 1)
    if match is None or not text.startswith("]", match.end()):
        raise SelectorError(f"{text!r}: [ at character {pos + 1} must hold *, a number or a quoted key")
    return ("index", int(match.group())), match.end() + 1


def parse_selector(text: object) -> Selector:
    """Parse `a.b`, `a[0]`, `a[*]`, `a.*`, `a.@keys` and `a["k"]`.

    Raises:
        SelectorError: what is wrong with it.
    """
    if not isinstance(text, str) or not text:
        raise SelectorError("a path must be a non-empty string such as command or args[*]")
    if len(text) > 256:
        raise SelectorError("a path is at most 256 characters")
    steps: list[tuple[str, Any]] = []
    first = _IDENT.match(text)
    if first is not None:
        steps.append(("key", first.group()))
        pos = first.end()
    elif text.startswith("["):
        step, pos = _bracket(text, 0)
        if step[0] != "key":
            raise SelectorError(f"{text!r}: a path starts with a field name")
        steps.append(step)
    else:
        raise SelectorError(f"{text!r}: a path starts with a field name")
    while pos < len(text):
        if text[pos] == ".":
            if text.startswith("*", pos + 1):
                steps.append(("values", None))
                pos += 2
            elif text.startswith("@keys", pos + 1):
                steps.append(("keys", None))
                pos += 6
            else:
                name = _IDENT.match(text, pos + 1)
                if name is None:
                    raise SelectorError(f"{text!r}: . at character {pos + 1} must be followed by a name, * or @keys")
                steps.append(("key", name.group()))
                pos = name.end()
        elif text[pos] == "[":
            step, pos = _bracket(text, pos)
            steps.append(step)
        else:
            raise SelectorError(f"{text!r}: unexpected {text[pos]!r} at character {pos + 1}")
        if len(steps) > MAX_SELECTOR_STEPS:
            raise SelectorError(f"{text!r}: a path takes at most {MAX_SELECTOR_STEPS} steps")
    return Selector(text, tuple(steps))


def text_lines(value: str) -> Iterator[tuple[int, str]]:
    """`(index, line)` for each line of `value`, a trailing `\\r` dropped and each
    line cut at `LINE_CHARS` characters."""
    for index, line in enumerate(value.split("\n")):
        if line.endswith("\r"):
            line = line[:-1]
        yield index, line[:LINE_CHARS]


def _as_text(value: object) -> str | None:
    """A scalar as the text `regex` reads; None for a list, a map or null."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        return str(value)
    return None


def _equal(value: object, operand: object) -> bool:
    if isinstance(value, bool) or isinstance(operand, bool):
        return isinstance(value, bool) and isinstance(operand, bool) and value is operand
    if isinstance(value, str) and isinstance(operand, (int, float)):
        return value == str(operand)
    if isinstance(operand, str) and isinstance(value, (int, float)):
        return str(value) == operand
    return value == operand


@dataclass(frozen=True)
class Leaf:
    """One operator applied to what a selector names."""

    selector: Selector
    op: str
    operand: Any
    quantifier: str = "any"
    each_match: bool = False
    matcher: Matcher | None = None

    def test(self, document: Mapping[str, Any], budget: Budget) -> bool:
        values = self.selector.values(document)
        if self.op == "exists":
            return bool(values) == bool(self.operand)
        if not values:
            return False
        if self.quantifier == "all":
            return all(self._one(v, budget) for v in values)
        return any(self._one(v, budget) for v in values)

    def _one(self, value: object, budget: Budget) -> bool:
        op, operand = self.op, self.operand
        if op == "equals":
            return _equal(value, operand)
        if op == "not-equals":
            return not _equal(value, operand)
        if op == "in":
            return any(_equal(value, o) for o in operand)
        if op in ("regex", "not-regex"):
            text = _as_text(value)
            if text is None:
                return False
            assert self.matcher is not None
            found = any(self.matcher.search(line, budget) for _i, line in text_lines(text))
            return found if op == "regex" else not found
        if op == "contains":
            if isinstance(value, str):
                return linear_find(value, operand) >= 0
            if isinstance(value, list):
                return any(_equal(item, operand) for item in value)
            if isinstance(value, dict):
                return operand in value
            return False
        if not isinstance(value, str):
            return False
        return value.startswith(operand) if op == "startswith" else value.endswith(operand)

    def matching_lines(self, document: Mapping[str, Any], budget: Budget) -> list[int]:
        """For a `report: each-match` leaf: the indexes of the lines that match."""
        assert self.matcher is not None
        out: list[int] = []
        for value in self.selector.values(document):
            text = _as_text(value)
            if text is None:
                continue
            out.extend(i for i, line in text_lines(text) if self.matcher.search(line, budget))
        return out


@dataclass(frozen=True)
class AllOf:
    children: tuple[Condition, ...]

    def test(self, document: Mapping[str, Any], budget: Budget) -> bool:
        return all(c.test(document, budget) for c in self.children)


@dataclass(frozen=True)
class AnyOf:
    children: tuple[Condition, ...]

    def test(self, document: Mapping[str, Any], budget: Budget) -> bool:
        return any(c.test(document, budget) for c in self.children)


@dataclass(frozen=True)
class NotOf:
    child: Condition

    def test(self, document: Mapping[str, Any], budget: Budget) -> bool:
        return not self.child.test(document, budget)


Condition = Union[Leaf, AllOf, AnyOf, NotOf]


def _shown(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    elif isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, (int, float)):
        text = str(value)
    else:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return text if len(text) <= MESSAGE_VALUE_CHARS else text[: MESSAGE_VALUE_CHARS - 3] + "..."


@dataclass(frozen=True)
class Message:
    """A rule's `message`: text with `{selector}` placeholders; `{{` and `}}` are braces."""

    parts: tuple[Union[str, Selector], ...]

    @property
    def selectors(self) -> tuple[Selector, ...]:
        return tuple(p for p in self.parts if isinstance(p, Selector))

    def render(self, document: Mapping[str, Any]) -> str:
        out: list[str] = []
        for part in self.parts:
            if isinstance(part, str):
                out.append(part)
            else:
                values = part.values(document)
                out.append(_shown(values[0]) if values else "")
        return "".join(out)


def parse_message(text: str) -> Message:
    """Split a message into text and placeholders.

    Raises:
        SelectorError: an unclosed brace or a placeholder that does not parse.
    """
    parts: list[Union[str, Selector]] = []
    literal: list[str] = []
    pos = 0
    while pos < len(text):
        if text.startswith("{{", pos) or text.startswith("}}", pos):
            literal.append(text[pos])
            pos += 2
        elif text[pos] == "{":
            end = text.find("}", pos)
            if end < 0:
                raise SelectorError(f"a {{ at character {pos + 1} of the message is not closed")
            if literal:
                parts.append("".join(literal))
                literal = []
            parts.append(parse_selector(text[pos + 1:end].strip()))
            pos = end + 1
        elif text[pos] == "}":
            raise SelectorError(f"a }} at character {pos + 1} of the message closes nothing; write }}}} for a brace")
        else:
            literal.append(text[pos])
            pos += 1
    if literal:
        parts.append("".join(literal))
    return Message(tuple(parts))


def leaves(condition: Condition) -> Sequence[Leaf]:
    """Every leaf of a condition, depth first."""
    out: list[Leaf] = []
    stack: list[Condition] = [condition]
    while stack:
        node = stack.pop()
        if isinstance(node, Leaf):
            out.append(node)
        elif isinstance(node, NotOf):
            stack.append(node.child)
        else:
            stack.extend(reversed(node.children))
    return out
