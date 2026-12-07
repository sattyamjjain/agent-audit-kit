"""The allow and deny lists of an org policy: `<kind>:<glob>` patterns, and package entries.

A server, host or package is judged by its identities, each a `(kind, value)`
pair: a server's key (`name`), its command's file name (`command`), every package
it launches (`npm`, `pypi`, `nuget`), the image it runs (`image`) and the host of
its URL (`host`). A pattern names one kind and a glob over the whole value: `*`
matches any run of characters, `/` and `.` included, and `?` one character; there
are no character classes, and nothing is a regular expression. Values and patterns
are compared as the registry compares names (`normalize`): npm and NuGet names
and images in lower case, PyPI names by PEP 503, hosts as `_helpers.url_hosts`
reads them (WHATWG, IDNA to punycode, lower case, no trailing dot, no port), so
`*.acme.internal` matches every host below `acme.internal` at any depth.

Matching stays linear in the identities judged: a pattern with no wildcard is a
dictionary key, and the glob patterns of a kind are grouped by their literal
prefix (else their literal suffix), each group one alternation compiled once
(`fnmatch.translate`, whose patterns do not backtrack), so an identity costs a
lookup per distinct prefix length and one regular-expression call per group whose
prefix it starts with. A list holds at most `MAX_PATTERNS` patterns of at most
`MAX_PATTERN_CHARS` characters.

A package entry (`packages:`) names one package, never a glob: a deny entry is
matched against the names a lockfile lists, which are read by name.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

__all__ = [
    "KINDS",
    "MAX_PATTERNS",
    "MAX_PATTERN_CHARS",
    "PACKAGE_REGISTRIES",
    "PackageEntry",
    "PatternError",
    "PatternList",
    "host_key",
    "normalize",
    "parse_package",
]

#: The kinds a server or host pattern names.
KINDS: tuple[str, ...] = ("npm", "pypi", "nuget", "image", "host", "name", "command")
#: The registries a package entry names.
PACKAGE_REGISTRIES: tuple[str, ...] = ("npm", "pypi", "nuget")
#: At most this many patterns in one list: a larger list is refused when the policy loads.
MAX_PATTERNS = 1000
#: At most this many characters in one pattern.
MAX_PATTERN_CHARS = 512

_WILDCARDS = frozenset("*?")
_PEP503_RE = re.compile(r"[-_.]+")
_DOCKER_HUB_PREFIXES = ("docker.io/library/", "index.docker.io/library/", "docker.io/", "index.docker.io/")
#: Stand-ins for `*` and `?` while a host pattern goes through the URL reader.
_STAR, _QUESTION = "aakwildstar", "aakwildquestion"


class PatternError(ValueError):
    """A pattern or package entry the policy cannot use; the message says why."""


def host_key(host: str) -> str:
    """A host `_helpers.url_hosts` read, as patterns compare it: no trailing dot,
    and a non-ASCII name as its IDNA punycode (`bücher.example` is
    `xn--bcher-kva.example`), so a pattern written either way matches it."""
    host = host.rstrip(".")
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _host(value: str) -> str | None:
    from agent_audit_kit.scanners._helpers import url_hosts

    hosts = url_hosts("https://" + value.strip() + "/")
    if len(hosts) != 1:
        return None
    return host_key(hosts[0]) or None


def normalize(kind: str, value: str) -> str:
    """`value` as a pattern of `kind` compares it (see the module docstring); ""
    for a host no URL reader reads."""
    text = value.strip()
    if kind in ("npm", "nuget", "command"):
        return text.lower()
    if kind == "pypi":
        return _PEP503_RE.sub("-", text).lower()
    if kind == "image":
        low = text.lower()
        for prefix in _DOCKER_HUB_PREFIXES:
            if low.startswith(prefix):
                return low[len(prefix):]
        return low
    if kind == "host":
        return _host(text) or ""
    return text


def _host_pattern(glob: str, where: str) -> str:
    """A host pattern read as a host is, its wildcards kept."""
    for label in glob.split("."):
        if _WILDCARDS.intersection(label) and not label.isascii():
            raise PatternError(f"{where}: a host label that holds a wildcard must be ASCII")
    stand_in = glob.replace("*", _STAR).replace("?", _QUESTION)
    host = _host(stand_in)
    if host is None:
        raise PatternError(f"{where}: {glob!r} is not a host name")
    return host.replace(_STAR, "*").replace(_QUESTION, "?")


@dataclass
class _Group:
    """Glob patterns that share a literal prefix (or suffix), as one alternation."""

    patterns: list[str] = field(default_factory=list)
    _regex: re.Pattern[str] | None = None

    def match(self, value: str) -> str | None:
        if self._regex is None:
            alternatives = "|".join(
                f"(?P<p{i}>{fnmatch.translate(p)})" for i, p in enumerate(self.patterns)
            )
            self._regex = re.compile(alternatives)
        found = self._regex.match(value)
        if found is None or found.lastgroup is None:
            return None
        return self.patterns[int(found.lastgroup[1:])]


@dataclass
class _KindIndex:
    exact: dict[str, str] = field(default_factory=dict)
    prefixed: dict[str, _Group] = field(default_factory=dict)
    suffixed: dict[str, _Group] = field(default_factory=dict)
    loose: _Group = field(default_factory=_Group)
    prefix_lengths: list[int] = field(default_factory=list)
    suffix_lengths: list[int] = field(default_factory=list)
    #: Each glob pattern, normalized, -> the pattern as the policy writes it.
    shown: dict[str, str] = field(default_factory=dict)

    def add(self, normalized: str, shown: str) -> None:
        if not _WILDCARDS.intersection(normalized):
            self.exact.setdefault(normalized, shown)
            return
        first = min(i for i, c in enumerate(normalized) if c in _WILDCARDS)
        last = max(i for i, c in enumerate(normalized) if c in _WILDCARDS)
        prefix, suffix = normalized[:first], normalized[last + 1:]
        if prefix:
            self.prefixed.setdefault(prefix, _Group()).patterns.append(normalized)
        elif suffix:
            self.suffixed.setdefault(suffix, _Group()).patterns.append(normalized)
        else:
            self.loose.patterns.append(normalized)
        self.shown.setdefault(normalized, shown)

    def seal(self) -> None:
        self.prefix_lengths = sorted({len(p) for p in self.prefixed})
        self.suffix_lengths = sorted({len(s) for s in self.suffixed})

    def match(self, value: str) -> str | None:
        hit = self.exact.get(value)
        if hit is not None:
            return hit
        for n in self.prefix_lengths:
            if n > len(value):
                break
            group = self.prefixed.get(value[:n])
            if group is not None:
                found = group.match(value)
                if found is not None:
                    return self.shown[found]
        for n in self.suffix_lengths:
            if n > len(value):
                break
            group = self.suffixed.get(value[len(value) - n:])
            if group is not None:
                found = group.match(value)
                if found is not None:
                    return self.shown[found]
        if self.loose.patterns:
            found = self.loose.match(value)
            if found is not None:
                return self.shown[found]
        return None


@dataclass
class PatternList:
    """One `allow` or `deny` list of `<kind>:<glob>` patterns, indexed by kind."""

    patterns: tuple[str, ...] = ()
    _index: dict[str, _KindIndex] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def parse(cls, raw: object, where: str, kinds: tuple[str, ...] = KINDS, bare: str = "") -> PatternList:
        """The list at `where` (`servers.allow`), validated. With `bare` (the
        `hosts` lists), an entry is a glob of that kind, its `<kind>:` optional.

        Raises:
            PatternError: not a list of strings, more than `MAX_PATTERNS`
                entries, an entry over `MAX_PATTERN_CHARS` characters, a kind
                outside `kinds`, an empty glob, a character class, or a host
                pattern no URL reader reads.
        """
        if raw is None:
            return cls()
        if not isinstance(raw, list):
            raise PatternError(f"{where} must be a list of `<kind>:<glob>` patterns")
        if len(raw) > MAX_PATTERNS:
            raise PatternError(f"{where} holds {len(raw)} patterns; a list holds at most {MAX_PATTERNS:,}")
        built = cls(tuple(str(p) for p in raw))
        for i, entry in enumerate(raw):
            typed = entry
            if bare and isinstance(entry, str) and not entry.lower().startswith(bare + ":"):
                typed = f"{bare}:{entry}"
            kind, normalized = _pattern(typed, f"{where}[{i}]", kinds)
            built._index.setdefault(kind, _KindIndex()).add(normalized, str(entry))
        for index in built._index.values():
            index.seal()
        return built

    def __bool__(self) -> bool:
        return bool(self.patterns)

    def match(self, identities: Iterable[tuple[str, str]]) -> str | None:
        """The first pattern, as written, that matches one of `identities`
        (`(kind, normalized value)` pairs), or None."""
        for kind, value in identities:
            index = self._index.get(kind)
            if index is None or not value:
                continue
            found = index.match(value)
            if found is not None:
                return found
        return None


def _pattern(entry: object, where: str, kinds: tuple[str, ...]) -> tuple[str, str]:
    if not isinstance(entry, str) or ":" not in entry:
        raise PatternError(f"{where}: a pattern is `<kind>:<glob>`, with kind one of {', '.join(kinds)}")
    if len(entry) > MAX_PATTERN_CHARS:
        raise PatternError(f"{where}: a pattern holds at most {MAX_PATTERN_CHARS} characters")
    kind, _, glob = entry.partition(":")
    kind = kind.strip().lower()
    if kind not in kinds:
        raise PatternError(f"{where}: {kind!r} is not a kind this list takes ({', '.join(kinds)})")
    glob = glob.strip()
    if not glob:
        raise PatternError(f"{where}: the pattern after `{kind}:` is empty")
    if "[" in glob or "]" in glob:
        raise PatternError(f"{where}: patterns take `*` and `?` only, not character classes")
    if kind == "host":
        return kind, _host_pattern(glob, where)
    return kind, normalize(kind, glob)


#: A package entry's registry name as `malicious_feed` and the lockfile readers name it.
FEED_ECOSYSTEM: dict[str, str] = {"npm": "npm", "pypi": "PyPI", "nuget": "NuGet"}


@dataclass(frozen=True)
class PackageEntry:
    """One `packages:` entry: `<registry>:<name>`, with `==version` or `@version`."""

    registry: str
    name: str        # normalized as the registry compares names
    version: str     # as written; "" for every release
    shown: str       # the entry as the policy writes it

    @property
    def ecosystem(self) -> str:
        return FEED_ECOSYSTEM[self.registry]


def parse_package(entry: object, where: str) -> PackageEntry:
    """A `packages:` entry, validated.

    Raises:
        PatternError: not `<registry>:<name>[==version|@version]` with registry
            one of `PACKAGE_REGISTRIES`, or a name holding a wildcard.
    """
    if not isinstance(entry, str) or ":" not in entry or len(entry) > MAX_PATTERN_CHARS:
        raise PatternError(
            f"{where}: a package entry is `<registry>:<name>`, optionally `==<version>` or `@<version>`, "
            f"with registry one of {', '.join(PACKAGE_REGISTRIES)}"
        )
    registry, _, rest = entry.partition(":")
    registry = registry.strip().lower()
    if registry not in PACKAGE_REGISTRIES:
        raise PatternError(f"{where}: {registry!r} is not a registry a package entry names "
                           f"({', '.join(PACKAGE_REGISTRIES)})")
    rest = rest.strip()
    if "==" in rest:
        name, _, version = rest.partition("==")
    elif "@" in rest[1:]:
        cut = rest.rindex("@")
        name, version = rest[:cut], rest[cut + 1:]
    else:
        name, version = rest, ""
    name, version = name.strip(), version.strip()
    if not name or _WILDCARDS.intersection(name) or "[" in name:
        raise PatternError(f"{where}: a package entry names one package, without `*` or `?`")
    if "@" in rest[1:] and not version:
        raise PatternError(f"{where}: the version after `@` is empty")
    return PackageEntry(registry, normalize(registry, name), version, entry)
