"""Version order for the registries whose versions are neither PEP 440 nor semver.

`malicious_feed.version_order` placed a version in PEP 440 order for PyPI and in
semver 2.0 order for everything else, so a Maven `2.0-beta9` (the first release
Log4Shell's GHSA-jfh8-c2jp-5v3q lists), a Spring `5.3.18.RELEASE`, a NuGet
four-part `3.8.0.7`, a gem `2.0.0.pre.rc1` or a Composer `2.7.1-pl` had no order and
never fell inside a range: an advisory or a `MAL-` record for them could not match.
This module gives each of those registries its own order, and
`malicious_feed.version_order` and `version_key` dispatch to it. Swift packages
(OSV's `SwiftURL`) are tagged with semver, which `malicious_feed` already orders.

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

RubyGems
--------
`gem_order` is `Gem::Version#<=>` as RubyGems 4 has it: a `-` is read as `.pre.`; a
trailing run of `.` and `0` after a letter or a dot is dropped (`1.0.0` is `1`), and in
a pre-release (a version with a letter) so is the first run of `0` and `.`, at the
start or after a dot, that a letter follows (`1.0.0.rc1` is `1.rc1`). The rest is split
into segments, each run of digits a number and each run of letters a word (the dots
only separate). Two versions compare segment by segment, a missing one read as 0:
numbers as numbers, words by their characters (case matters, as in Ruby), and a word
below any number, so `1.0.0.a < 1.0.0.rc1 < 1.0.0 < 1.0.0.1` and
`2.0.0.pre.rc1 < 2.0.0.rc1`. A version must start with a digit (`1.0.0`, `0.23.0`,
`7.0.0.rc1`); a gem's platform (`1.15.4-x86_64-linux` in a Gemfile.lock) is the
lockfile reader's to strip.

Composer (Packagist)
--------------------
`composer_order` is Composer's own: `VersionParser::normalize`, then PHP's
`version_compare`. A leading `v` and build metadata (`+...`) are dropped; one to
four numbers, a missing one 0 (`1.2` is `1.2.0.0`); then an optional stability with
optional numbers, `alpha` (or `a`), `beta` (or `b`), `RC`, `patch` (or `pl`, `p`), or
`stable`, which is the release. The ranks are `alpha < beta < RC < (release) < patch`,
a number after a stability counts (`beta < beta1 < beta2`), and so
`2.7.1 < 2.7.1-pl < 2.7.2` and `1.0.0-RC1 = 1.0.0-rc.1`. A development version
(`dev-main`, `1.0.x-dev`, `2.0.0-beta1-dev`) and a date version longer than five
digits (`20230101`) have no order, so they are never judged.

Bounds: each function refuses text over `MAX_VERSION_CHARS` characters or with
more than `MAX_VERSION_TOKENS` items, labels or segments (it returns None, as for
text that is not a version), and reads the text once, so a crafted version costs
only its length.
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


# ---- RubyGems ----------------------------------------------------------------------------

# `Gem::Version::VERSION_PATTERN`: a number first, then `.`-separated letters and digits,
# then an optional `-` part. Each repetition opens with its own separator, so the
# pattern never has two ways to read a text.
_GEM_RE = re.compile(r"[0-9]+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_GEM_SEGMENT_RE = re.compile(r"[0-9]+|[A-Za-z]+")

_Segment = Union[int, str]


def _without_trailing_zeros(text: str) -> str:
    """`sub(/(?<=[a-zA-Z.])[.0]+\\z/, "")`: the trailing run of `.` and `0` dropped from
    its first character that follows a letter or a dot."""
    start = len(text)
    while start and text[start - 1] in ".0":
        start -= 1
    for index in range(max(start, 1), len(text)):
        if text[index - 1] == "." or text[index - 1].isalpha():
            return text[:index]
    return text


def _without_zeros_before_word(text: str) -> str:
    """`sub(/(?<=\\.|\\A)[0.]+(?=[a-zA-Z])/, "")`: the first run of `0` and `.`, at the
    start or after a dot, that a letter follows, dropped. A run a digit follows fails
    from every start inside it, so the search goes on after it."""
    index = 0
    while index < len(text):
        if text[index] in "0." and (index == 0 or text[index - 1] == "."):
            end = index
            while end < len(text) and text[end] in "0.":
                end += 1
            if end < len(text) and text[end].isalpha():
                return text[:index] + text[end:]
            index = end
        else:
            index += 1
    return text


def _gem_segments(version: str) -> tuple[_Segment, ...] | None:
    """`Gem::Version#canonical_segments` (RubyGems 4), or None for text that is not a
    gem version."""
    text = version.strip()
    if not text or len(text) > MAX_VERSION_CHARS or not _GEM_RE.fullmatch(text):
        return None
    text = _without_trailing_zeros(text.replace("-", ".pre."))
    if any(char.isalpha() for char in text):
        text = _without_zeros_before_word(text)
    segments: list[_Segment] = []
    for m in _GEM_SEGMENT_RE.finditer(text):
        if len(segments) == MAX_VERSION_TOKENS:
            return None
        found = m.group()
        segments.append(int(found) if found.isdigit() else found)
    return tuple(segments)


def _gem_compare(left: tuple[_Segment, ...], right: tuple[_Segment, ...]) -> int:
    """`Gem::Version#<=>` on canonical segments: -1, 0 or 1."""
    for index in range(max(len(left), len(right))):
        mine = left[index] if index < len(left) else 0
        theirs = right[index] if index < len(right) else 0
        if mine == theirs:
            continue
        if isinstance(mine, str) != isinstance(theirs, str):
            return -1 if isinstance(mine, str) else 1  # a word sorts below a number
        return _sign(mine, theirs)
    return 0


@functools.total_ordering
class GemVersion:
    """A RubyGems version in `Gem::Version` order (see the module docstring)."""

    __slots__ = ("segments",)

    def __init__(self, segments: tuple[_Segment, ...]) -> None:
        self.segments = segments

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, GemVersion):
            return NotImplemented
        return _gem_compare(self.segments, other.segments) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, GemVersion):
            return NotImplemented
        return _gem_compare(self.segments, other.segments) < 0

    def __hash__(self) -> int:
        return hash(self.segments)  # canonical segments: equal versions have equal ones

    def __repr__(self) -> str:
        return f"GemVersion({_gem_text(self.segments)!r})"


def _gem_text(segments: tuple[_Segment, ...]) -> str:
    """Canonical segments as a version that parses back to them, `.` between each: a `0`
    goes before the first word, for the parse to drop as the first run of zeros before
    a letter, so a later one (`1.a.2.0.b`, whose `0` is a segment) is kept."""
    parts = [str(s) for s in segments]
    first_word = next((i for i, s in enumerate(segments) if isinstance(s, str)), None)
    if first_word is not None:
        parts.insert(first_word, "0")
    return ".".join(parts) or "0"


def gem_order(version: str) -> tuple[Any, ...] | None:
    """A gem version as a one-item tuple that orders as `Gem::Version` does, or None."""
    segments = _gem_segments(version)
    return None if segments is None else (GemVersion(segments),)


def gem_key(version: str) -> str:
    """A gem version as the feeds compare a listed version: its canonical segments, so
    `1.0.0.rc1` and `1.rc1` are one; the text as written when it has no order."""
    segments = _gem_segments(version)
    return version.strip() if segments is None else _gem_text(segments)


# ---- Composer (Packagist) ----------------------------------------------------------------

# `VersionParser::normalize`'s classic form, without its possessive quantifiers: a
# leading `v`, one to four numbers, then a stability and its numbers. The numbers after a
# stability are written `\d*(?:[.-]\d+)*`, which reads them one way only, where
# Composer's `(?:[.-]?\d+)*` could split a run of digits many ways.
_COMPOSER_RE = re.compile(
    r"v?(\d{1,5})(?:\.(\d{1,10}))?(?:\.(\d{1,10}))?(?:\.(\d{1,10}))?"
    r"(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)(\d{0,10}(?:[.-]\d{1,10}){0,30}))?[._-]?",
    re.IGNORECASE,
)
_COMPOSER_STABILITY = {"a": "alpha", "alpha": "alpha", "b": "beta", "beta": "beta", "rc": "RC",
                       "p": "patch", "pl": "patch", "patch": "patch"}
# PHP `version_compare`'s special forms, by rank; a number ranks as `#`, 4.
_PHP_RANK = {"alpha": 1, "beta": 2, "RC": 3, "patch": 5}
_PHP_NUMBER = 4
# What a version ends with, ranked so a number after it sorts above it and a word after
# it sorts as the word's rank against a number's: `version_compare`'s rule for a longer
# version whose shorter prefix is equal.
_COMPOSER_END = (_PHP_NUMBER, -1)


def _composer_parts(version: str) -> tuple[tuple[int, ...], str, tuple[int, ...]] | None:
    """(four numbers, stability or "", the numbers after it) after Composer's
    normalisation, or None for a development, date or malformed version."""
    text = version.strip()
    if not text or len(text) > MAX_VERSION_CHARS or any(char.isspace() for char in text):
        return None
    text = text.split("+", 1)[0]  # build metadata
    if "dev" in text.lower():
        return None
    m = _COMPOSER_RE.fullmatch(text)
    if m is None:
        return None
    numbers = tuple(int(m.group(i) or 0) for i in range(1, 5))
    word = (m.group(5) or "").lower()
    if not word or word == "stable":
        return numbers, "", ()
    after = tuple(int(n) for n in re.split(r"[.-]", m.group(6)) if n) if m.group(6) else ()
    if len(after) > MAX_VERSION_TOKENS:
        return None
    return numbers, _COMPOSER_STABILITY[word], after


def composer_order(version: str) -> tuple[Any, ...] | None:
    """A Composer version as a tuple that orders as Composer orders versions, or None."""
    parts = _composer_parts(version)
    if parts is None:
        return None
    numbers, word, after = parts
    tokens = [(_PHP_NUMBER, n) for n in numbers]
    if word:
        tokens.append((_PHP_RANK[word], 0))
        tokens.extend((_PHP_NUMBER, n) for n in after)
    return (*tokens, _COMPOSER_END)


def composer_key(version: str) -> str:
    """A Composer version as the feeds compare a listed version: its normalised text
    (`2.7.1.0-patch`, `1.0.0.0-RC1`), so `v1.0` and `1.0.0.0` are one; lower case as
    written when it has no order."""
    parts = _composer_parts(version)
    if parts is None:
        return version.strip().lower()
    numbers, word, after = parts
    text = ".".join(str(n) for n in numbers)
    if word:
        text += "-" + word + ".".join(str(n) for n in after)
    return text


# ---- dispatch ----------------------------------------------------------------------------

_ORDERS = {"Maven": maven_order, "NuGet": nuget_order, "RubyGems": gem_order, "Packagist": composer_order}
_KEYS = {"Maven": maven_key, "NuGet": nuget_key, "RubyGems": gem_key, "Packagist": composer_key}

#: The registries this module orders, as the feeds name them.
ORDERED_HERE = frozenset(_ORDERS)


def order(ecosystem: str, version: str) -> tuple[Any, ...] | None:
    """The order of one of `ORDERED_HERE` (`maven_order`, `nuget_order`, `gem_order`,
    `composer_order`); None for any other registry."""
    found = _ORDERS.get(ecosystem)
    return None if found is None else found(version)


def key(ecosystem: str, version: str) -> str:
    """The key of one of `ORDERED_HERE` (`maven_key`, `nuget_key`, `gem_key`,
    `composer_key`); the text lower case otherwise."""
    found = _KEYS.get(ecosystem)
    return version.strip().lower() if found is None else found(version)


__all__ = [
    "GemVersion",
    "MAX_VERSION_CHARS",
    "MAX_VERSION_TOKENS",
    "MavenVersion",
    "ORDERED_HERE",
    "composer_key",
    "composer_order",
    "gem_key",
    "gem_order",
    "key",
    "maven_key",
    "maven_order",
    "maven_text",
    "nuget_key",
    "nuget_order",
    "order",
]
