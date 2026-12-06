"""Version order for the registries whose versions are neither PEP 440 nor semver.

`malicious_feed.version_order` placed a version in PEP 440 order for PyPI and in
semver 2.0 order for everything else, so a Maven `2.0-beta9` (the first release
Log4Shell's GHSA-jfh8-c2jp-5v3q lists), a Spring `5.3.18.RELEASE` or a NuGet
four-part `3.8.0.7` had no order and never fell inside a range: an advisory or a
`MAL-` record for them could not match. This module gives each of those registries
its own order, and `malicious_feed.version_order` and `version_key` dispatch to it.

Maven
-----
`maven_order` is Maven's `ComparableVersion` (maven-artifact 3.8), the order Maven
itself and OSV's Maven ecosystem use:

* the text is lower-cased and split into items on `.`, on `-`, and where digits
  and other characters meet; a `-` or a digit/letter change opens a sub-list, so
  `1-a1` is `1`, then the list `alpha`, then the list `1`;
* a number is compared as a number (`1.10` after `1.9`); a qualifier ranks
  `alpha < beta < milestone < rc = cr < snapshot < "" = ga = final = release < sp`,
  `a`, `b` and `m` directly followed by a digit standing for alpha, beta and
  milestone, and any other qualifier sorts after `sp`, by its text;
* trailing nulls (`0`, `""`, an empty list) are dropped from each list, so `1.0`,
  `1.0.0`, `1-ga` and `1.final` are all `1`, and `1.0-alpha` is `1-alpha`;
* a list compared with nothing (the shorter version's end) compares each of its
  items with nothing: `1-rc1 < 1 < 1-sp`, `1 < 1.1`, `1.alpha < 1`.

Two versions that compare equal print the same `maven_key`, which is what the feeds
store and compare a listed version by.

NuGet
-----
`nuget_order` is NuGet's `NuGetVersion` order: up to four numbers, a missing one
read as 0 (`1.0` is `1.0.0.0`), then SemVer 2.0 pre-release labels compared one by
one, a number as a number and below any text, text without regard to case
(`1.0.0-RC1` is `1.0.0-rc1`), fewer labels first when one list starts the other,
and a release after its pre-releases. Build metadata (`+sha`) is ignored. Text that
is not such a version (a range, a floating `1.*`, an MSBuild `$(Var)`) has no order.

Bounds: each function refuses text over `MAX_VERSION_CHARS` characters or with
more than `MAX_VERSION_TOKENS` items or labels (it returns None, as for text that is
not a version), and reads the text once, so a crafted version costs only its length.
"""

from __future__ import annotations

import functools
import re
from typing import Any, Union

#: Text longer than this is no version (None).
MAX_VERSION_CHARS = 128
#: A version with more items (Maven) or labels (NuGet) than this is no version (None).
MAX_VERSION_TOKENS = 32

# ---- Maven ------------------------------------------------------------------------------

_MAVEN_QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_MAVEN_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_MAVEN_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
_RELEASE_RANK = (_MAVEN_QUALIFIERS.index(""), "")
_DIGITS = frozenset("0123456789")
# What a Maven version is written with: a letter or digit first, then letters, digits
# and `.`, `-`, `_`, `+`, `~`. Anything else (a space, `<`, `,`, `$`, `&`) is not a
# version, so NVD's `< 2.3.1` is read as a comparator and an unresolved `${x}` or
# `&x;` is never ordered.
_MAVEN_TEXT_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+~-]*")

# An item: an int (a number), a str (a qualifier) or a tuple of items (a sub-list).
_Item = Union[int, str, tuple]


def _qualifier_rank(value: str) -> tuple[int, str]:
    """Where a qualifier sorts: a known one by its place, any other after them all, by text."""
    try:
        return _MAVEN_QUALIFIERS.index(value), ""
    except ValueError:
        return len(_MAVEN_QUALIFIERS), value


def _sign(a: Any, b: Any) -> int:
    return (a > b) - (a < b)


def _compare(left: _Item, right: _Item | None) -> int:
    """`ComparableVersion`'s Item.compareTo: -1, 0 or 1; `right` None is the end of
    the other version."""
    if isinstance(left, int):
        if right is None:
            return 0 if left == 0 else 1
        return _sign(left, right) if isinstance(right, int) else 1
    if isinstance(left, str):
        if right is None:
            return _sign(_qualifier_rank(left), _RELEASE_RANK)
        if isinstance(right, str):
            return _sign(_qualifier_rank(left), _qualifier_rank(right))
        return -1  # a qualifier sorts below a number and below a sub-list
    if right is None:
        for item in left:
            found = _compare(item, None)
            if found:
                return found
        return 0
    if not isinstance(right, tuple):
        return -1 if isinstance(right, int) else 1
    for index in range(max(len(left), len(right))):
        mine = left[index] if index < len(left) else None
        theirs = right[index] if index < len(right) else None
        if mine is None:
            found = 0 if theirs is None else -_compare(theirs, None)
        else:
            found = _compare(mine, theirs)
        if found:
            return found
    return 0


def _is_null(item: _Item) -> bool:
    return item == 0 if isinstance(item, int) else item == "" if isinstance(item, str) else not item


def _normalized(items: list[Any]) -> tuple[_Item, ...]:
    """A list with its trailing nulls dropped, looking past non-null sub-lists as
    `ListItem.normalize` does; its sub-lists are normalized first."""
    out = [_normalized(item) if isinstance(item, list) else item for item in items]
    index = len(out) - 1
    while index >= 0:
        if _is_null(out[index]):
            del out[index]
        elif not isinstance(out[index], tuple):
            break
        index -= 1
    return tuple(out)


def _string_item(text: str, followed_by_digit: bool) -> str:
    if followed_by_digit and len(text) == 1:
        text = _MAVEN_SHORT.get(text, text)
    return _MAVEN_ALIASES.get(text, text)


def _maven_items(version: str) -> tuple[_Item, ...] | None:
    """`ComparableVersion.parseVersion`, or None past the bounds or for no text."""
    text = version.strip().lower()
    if not text or len(text) > MAX_VERSION_CHARS or not _MAVEN_TEXT_RE.fullmatch(text):
        return None
    root: list[Any] = []
    current = root
    count = 0
    is_digit = False
    start = 0

    def item(digit: bool, chunk: str) -> _Item:
        return int(chunk) if digit else _string_item(chunk, False)

    def add(value: Any) -> None:
        nonlocal count
        count += 1
        current.append(value)

    for index, char in enumerate(text):
        if char in ".-":
            add(0 if index == start else item(is_digit, text[start:index]))
            start = index + 1
            if char == "-":
                sub: list[Any] = []
                add(sub)
                current = sub
        elif char in _DIGITS:
            if not is_digit and index > start:
                add(_string_item(text[start:index], True))
                start = index
                sub = []
                add(sub)
                current = sub
            is_digit = True
        else:
            if is_digit and index > start:
                add(int(text[start:index]))
                start = index
                sub = []
                add(sub)
                current = sub
            is_digit = False
        if count > MAX_VERSION_TOKENS:
            return None
    if len(text) > start:
        add(item(is_digit, text[start:]))
    if count > MAX_VERSION_TOKENS:
        return None
    return _normalized(root)


def _render(items: tuple[_Item, ...]) -> str:
    """Items as text that parses back to them: `.` between items, `-` before a
    sub-list, the release qualifier as `ga`."""
    parts: list[str] = []
    for index, item in enumerate(items):
        if isinstance(item, tuple):
            parts.append("-" + _render(item))
        else:
            text = str(item) if isinstance(item, int) else (item or "ga")
            parts.append(text if index == 0 else "." + text)
    return "".join(parts)


@functools.total_ordering
class MavenVersion:
    """A Maven version in `ComparableVersion` order (see the module docstring)."""

    __slots__ = ("items",)

    def __init__(self, items: tuple[_Item, ...]) -> None:
        self.items = items

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MavenVersion):
            return NotImplemented
        return _compare(self.items, other.items) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, MavenVersion):
            return NotImplemented
        return _compare(self.items, other.items) < 0

    def __hash__(self) -> int:
        return hash(self.items)

    def __repr__(self) -> str:
        return f"MavenVersion({maven_text(self.items)!r})"


def maven_text(items: tuple[_Item, ...]) -> str:
    """The canonical text of parsed items: `0` for the empty version."""
    return _render(items) or "0"


def maven_order(version: str) -> tuple[Any, ...] | None:
    """A Maven version as a one-item tuple that orders as Maven orders versions, or
    None past the bounds or for text that is not written as a version."""
    items = _maven_items(version)
    return None if items is None else (MavenVersion(items),)


def maven_key(version: str) -> str:
    """A Maven version as the feeds compare a listed version: its canonical text, so
    `1.0`, `1.0.0` and `1-ga` are one; lower case as written when it has no order."""
    items = _maven_items(version)
    return version.strip().lower() if items is None else maven_text(items)


# ---- NuGet ------------------------------------------------------------------------------

_NUGET_RE = re.compile(
    r"(\d{1,10})(?:\.(\d{1,10}))?(?:\.(\d{1,10}))?(?:\.(\d{1,10}))?"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def _nuget_parts(version: str) -> tuple[tuple[int, int, int, int], tuple[str, ...]] | None:
    text = version.strip()
    if not text or len(text) > MAX_VERSION_CHARS:
        return None
    m = _NUGET_RE.fullmatch(text)
    if m is None:
        return None
    numbers = tuple(int(m.group(i) or 0) for i in range(1, 5))
    labels = tuple(m.group(5).split(".")) if m.group(5) else ()
    if len(labels) > MAX_VERSION_TOKENS:
        return None
    return (numbers[0], numbers[1], numbers[2], numbers[3]), labels


def _label_key(label: str) -> tuple[int, int, str]:
    return (0, int(label), "") if label.isdigit() else (1, 0, label.lower())


def nuget_order(version: str) -> tuple[Any, ...] | None:
    """A NuGet version as a tuple that orders as NuGet orders versions, or None."""
    parts = _nuget_parts(version)
    if parts is None:
        return None
    numbers, labels = parts
    tail: tuple[Any, ...] = (0,) + tuple(_label_key(label) for label in labels) if labels else (1,)
    return (*numbers, tail)


def nuget_key(version: str) -> str:
    """A NuGet version as the feeds compare a listed version: NuGet's normalized
    text (three numbers, a fourth when it is not 0, labels lower case, no build
    metadata), so `1.0` and `1.0.0.0` are one; lower case as written when it has no order."""
    parts = _nuget_parts(version)
    if parts is None:
        return version.strip().lower()
    (major, minor, patch, revision), labels = parts
    text = f"{major}.{minor}.{patch}" + (f".{revision}" if revision else "")
    if labels:
        text += "-" + ".".join(str(int(label)) if label.isdigit() else label.lower() for label in labels)
    return text


# ---- dispatch ----------------------------------------------------------------------------

#: The registries this module orders, as the feeds name them.
ORDERED_HERE = frozenset({"Maven", "NuGet"})


def order(ecosystem: str, version: str) -> tuple[Any, ...] | None:
    """`maven_order` or `nuget_order` for one of `ORDERED_HERE`; None for any other."""
    if ecosystem == "Maven":
        return maven_order(version)
    if ecosystem == "NuGet":
        return nuget_order(version)
    return None


def key(ecosystem: str, version: str) -> str:
    """`maven_key` or `nuget_key` for one of `ORDERED_HERE`; the text lower case otherwise."""
    if ecosystem == "Maven":
        return maven_key(version)
    if ecosystem == "NuGet":
        return nuget_key(version)
    return version.strip().lower()


__all__ = [
    "MAX_VERSION_CHARS",
    "MAX_VERSION_TOKENS",
    "MavenVersion",
    "ORDERED_HERE",
    "key",
    "maven_key",
    "maven_order",
    "maven_text",
    "nuget_key",
    "nuget_order",
    "order",
]
