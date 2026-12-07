"""Maven, NuGet, RubyGems, Packagist and Swift dependency files, read for the offline feeds.

AAK-KNOWN-VULN-001 and AAK-MALICIOUS-RELEASE-001 judged what a project's PyPI,
npm, crates.io and Go files name; a Java, Kotlin, .NET, Ruby, PHP or Swift project,
where the MCP Java, Kotlin, C#, Ruby, PHP and Swift SDKs and Semantic Kernel live,
named nothing either rule read. This module reads the files a build resolves from,
in the shape `mcp_cve_pins_2026_07._lockfile_raw_entries` returns (canonical name ->
[(line, version)], file order), and `entries` is the one dispatcher both
scanners call, so neither grows a branch per format.

Lockfiles, read for what they resolve (`MAX_LOCKFILE_BYTES`, 32 MiB):

* `gradle.lockfile`, and `gradle/dependency-locks/*.lockfile` (Gradle before 7): a
  line `group:artifact:version=configurations` per resolved module; `empty=` and
  comments are skipped;
* `packages.lock.json`: every `dependencies.<framework>[/<runtime>].<Id>` object's
  `resolved` version, read as the npm lockfile reader reads entries (an entry's
  version between its key and the next object key), so a project reference, which
  has none, is skipped;
* `Gemfile.lock`: each gem line of a `GEM` section's `specs:`, four spaces in,
  `name (version)` or `name (version-platform)`, the platform dropped; the six-space
  lines under it are that gem's own requirements and are skipped, and so are the
  `GIT` and `PATH` sections, whose gems come from a repository or a directory rather
  than from rubygems.org, and `CHECKSUMS`;
* `composer.lock`: each package's `"name"` and the `"version"` after it, up to the
  next `"name"` key, in `packages` and `packages-dev` alike; Composer writes the name
  first and the version second, and a `"name"` with no version after it (an author's)
  is skipped;
* `Package.resolved` (SwiftPM's lockfile, format 1, 2 or 3, at the package root or
  inside an Xcode project or workspace): each pin's repository, `repositoryURL` (1)
  or `location` (2 and 3), read as `malicious_feed.swift_url_name` names it, and its
  `state`'s `version`, up to the next pin; a pin to a branch or a revision has no
  version, so the advisory rule skips it.

A Gemfile, a composer.json and a Package.swift state ranges, which their lockfiles
resolve, and are not read.

Manifests, read for the exact versions they require (`MAX_MANIFEST_BYTES`, 2 MB). A
version there is what the build asks for and may be raised by conflict resolution,
as a go.mod `require` may, so the scanners say a manifest "requires" a release:

* `pom.xml`: every `<dependency>`, `<plugin>` and `<extension>` element's
  `groupId`, `artifactId` and `version`, `<dependencyManagement>` and plugin
  dependencies included, with `${name}` resolved against the same file's top-level
  `<properties>` and `${project.version}`, `${project.groupId}` and
  `${project.parent.version}` (and their `pom.` forms), at most
  `MAX_PROPERTY_DEPTH` levels deep. A plugin without a `groupId` is Maven's
  `org.apache.maven.plugins`. XML comments are skipped; nothing is fetched, so a
  parent POM, a BOM or a property set elsewhere is not read;
* `build.gradle` and `build.gradle.kts`: string notation `"group:artifact:version"`
  (a classifier or `@ext` after it allowed) and map notation `group: 'g', name:
  'a', version: 'v'` (`=` in Kotlin), with `$name` or `${name}` resolved against an
  assignment in the same file (`val mcpVersion = "1.2.3"`, `ext.x = '1.2.3'`), the
  rule `jvm_mcp_sdk_pins` resolves its coordinates by;
* `libs.versions.toml` (a Gradle version catalog): `[libraries]` entries written
  as `"g:a:v"` or with `module`, or `group` and `name`, and `version` or
  `version.ref` into `[versions]`;
* `*.csproj`, `*.fsproj` and `*.vbproj`: `<PackageReference Include=...>` with a
  `Version` or `VersionOverride` attribute or child element (the override wins);
* `Directory.Packages.props`: `<PackageVersion>` and `<GlobalPackageReference>`
  with `Include` and `Version`. A project's versionless `PackageReference` takes
  its version from here, so the finding is on this file, where the version is
  written and fixed, not repeated in every project that names the package;
* `packages.config`: `<package id=... version=...>`.

A version is judged only when it is one: a Maven or Gradle version must start with
a digit, so an unresolved `${x}`, `latest.release` or an entity is not; a Gradle
dynamic version (`1.+`), a Maven or NuGet range (`[1.0,2.0)`, `[1.0]`), a NuGet
floating `1.*` and an MSBuild `$(Var)` are not judged. A manifest entry without a
version it can judge (none of those, or none at all) comes back with the version
"", as a lockfile entry without one does: the advisory rule skips it, and the
malicious-release rule matches it only against an entry listing every release, as
it reads a range in a requirements file. Every reader is one pass,
its patterns bounded, and the XML ones walk tags once with a stack whose names
are counted, so a closing tag that matches nothing open costs nothing and one
that closes many pops each once.
"""

from __future__ import annotations

import itertools
import re
from typing import AbstractSet, Callable, Iterator, NamedTuple

from agent_audit_kit.malicious_feed import canonical_name
from agent_audit_kit.versioning import nuget_order

from ._helpers import linear_find, loads_json
from ._manifest_deps import MAX_LOCKFILE_BYTES, MAX_MANIFEST_BYTES
from .mcp_cve_pins_2026_07 import _entry_versions, _json_object_heads, _lockfile_raw_entries

#: How many `${name}` levels a Maven property is resolved through.
MAX_PROPERTY_DEPTH = 8
# A resolved value longer than this is no version (bounds what nested properties cost).
_MAX_RESOLVED_CHARS = 256

# The readers this module owns, by the name `dependency_file` gives them.
LOCKFILE_READERS = frozenset({"gradle.lockfile", "packages.lock.json", "gemfile.lock", "composer.lock",
                              "package.resolved"})
MANIFEST_READERS = frozenset({
    "pom.xml", "build.gradle", "libs.versions.toml", "csproj", "directory.packages.props", "packages.config",
})
_PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj")
# A Maven or Gradle version that names one release: a digit first, no range, no `+`.
_EXACT_RE = re.compile(r"[0-9][0-9A-Za-z._~-]{0,127}")
# The `pom.xml` element whose own groupId, artifactId and version name a package.
_POM_COORDINATES = frozenset({"dependency", "plugin", "extension"})
_POM_FIELDS = ("groupid", "artifactid", "version")
_DEFAULT_PLUGIN_GROUP = "org.apache.maven.plugins"


def dependency_file(name: str, parent: str = "") -> tuple[str, str] | None:
    """(registry, reader) for a Maven, NuGet, RubyGems, Packagist or Swift file this
    module reads, else None.

    Args:
        name: The file's name, any case.
        parent: The name of the directory it is in (a Gradle 6 lockfile lives in
            `gradle/dependency-locks/`).
    """
    low = name.lower()
    if low == "gradle.lockfile" or (low.endswith(".lockfile") and parent.lower() == "dependency-locks"):
        return "Maven", "gradle.lockfile"
    if low == "packages.lock.json":
        return "NuGet", "packages.lock.json"
    if low == "pom.xml":
        return "Maven", "pom.xml"
    if low in ("build.gradle", "build.gradle.kts"):
        return "Maven", "build.gradle"
    if low == "libs.versions.toml":
        return "Maven", "libs.versions.toml"
    if low.endswith(_PROJECT_SUFFIXES) and len(low) > 7:
        return "NuGet", "csproj"
    if low == "directory.packages.props":
        return "NuGet", "directory.packages.props"
    if low == "packages.config":
        return "NuGet", "packages.config"
    if low == "gemfile.lock":
        return "RubyGems", "gemfile.lock"
    if low == "composer.lock":
        return "Packagist", "composer.lock"
    if low == "package.resolved":
        return "SwiftURL", "package.resolved"
    return None


def read_limit(reader: str) -> int:
    """The most bytes read of a file this reader takes: a manifest's 2 MB, else a lockfile's 32 MiB."""
    return MAX_MANIFEST_BYTES if reader in MANIFEST_READERS else MAX_LOCKFILE_BYTES


def verb(reader: str) -> str:
    """How a finding says the file names its release: a lockfile "resolves" one, while a
    go.mod or a manifest "requires" one, a minimum the build may raise."""
    return "requires" if reader == "go.mod" or reader in MANIFEST_READERS else "resolves"


# ---- shared pieces --------------------------------------------------------------------------


_NOT_NEWLINE_RE = re.compile(r"[^\n]")


def _blank_between(text: str, opener: str, closer: str) -> str:
    """`text` with every span from `opener` to the next `closer` blanked to spaces,
    newlines kept, so offsets and lines are unchanged. An unclosed span runs to the
    end, as XML reads an unclosed comment. One pass: each search starts where the
    last span ended."""
    parts: list[str] = []
    at = 0
    while True:
        start = linear_find(text, opener, at)
        if start < 0:
            break
        end = linear_find(text, closer, start + len(opener))
        stop = len(text) if end < 0 else end + len(closer)
        parts.append(text[at:start])
        parts.append(_NOT_NEWLINE_RE.sub(" ", text[start:stop]))
        at = stop
        if end < 0:
            break
    if not parts:
        return text
    parts.append(text[at:])
    return "".join(parts)


def _blank_xml_comments(text: str) -> str:
    """`text` with every `<!-- ... -->` blanked (see `_blank_between`)."""
    return _blank_between(text, "<!--", "-->")


# One tag: `<name attrs>`, `</name>` or `<name/>`. The name is read whole (the
# lookahead stops a shorter name being tried), and an attribute value stops at the
# next `<`, which XML does not allow inside one, so a tag that never closes costs
# only the text up to the next tag.
_XML_TAG_RE = re.compile(r"""<(/?)([A-Za-z_][\w.:-]*)(?![\w.:-])((?:[^<>"']|"[^"<]*"|'[^'<]*')*)>""")
_XML_ATTR_RE = re.compile(r"""([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')""")


class _Open:
    __slots__ = ("name", "raw", "attrs", "start", "end", "has_child")

    def __init__(self, name: str, raw: str, attrs: str, start: int, end: int) -> None:
        self.name, self.raw, self.attrs, self.start, self.end = name, raw, attrs, start, end
        self.has_child = False


class _Element(NamedTuple):
    name: str               # lower case, without a namespace prefix
    raw: str                # as written (a Maven property's name is case-sensitive)
    attrs: str              # the text of the opening tag after the name
    start: int              # offset of its `<`
    text: str | None        # the content of a leaf element; None for one with children
    parents: list[_Open]    # the open elements around it, outermost first (live: read it now)


def _xml_elements(text: str) -> Iterator[_Element]:
    """Each element of an XML text as it closes, children before their parent.

    An element whose closing tag is missing is closed by the first closing tag of an
    element around it, as a lenient parser would; a closing tag that matches nothing
    open is skipped. The open elements' names are counted, so neither costs more
    than the elements it closes.
    """
    stack: list[_Open] = []
    open_names: dict[str, int] = {}
    for m in _XML_TAG_RE.finditer(text):
        raw = m.group(2)
        name = raw.rpartition(":")[2].lower()
        if m.group(1):
            if not open_names.get(name):
                continue
            while stack:
                top = stack.pop()
                open_names[top.name] -= 1
                closes = top.name == name
                body = text[top.end:m.start()] if closes and not top.has_child else None
                yield _Element(top.name, top.raw, top.attrs, top.start, body, stack)
                if closes:
                    break
            continue
        if stack:
            stack[-1].has_child = True
        attrs = m.group(3)
        if attrs.endswith("/"):
            yield _Element(name, raw, attrs[:-1], m.start(), None, stack)
            continue
        stack.append(_Open(name, raw, attrs, m.start(), m.end()))
        open_names[name] = open_names.get(name, 0) + 1


def _attributes(attrs: str) -> dict[str, str]:
    """An opening tag's attributes, names lower case (MSBuild reads them without case)."""
    return {m.group(1).lower(): (m.group(2) if m.group(2) is not None else m.group(3) or "").strip()
            for m in _XML_ATTR_RE.finditer(attrs)}


# ---- Maven --------------------------------------------------------------------------------

_PROPERTY_RE = re.compile(r"\$\{([^${}\s]{1,128})\}")


def _resolved(value: str | None, lookup: dict[str, str]) -> str | None:
    """`value` with its `${name}` references replaced, at most `MAX_PROPERTY_DEPTH`
    levels deep; None when one is not known or the result grows past the bound."""
    if value is None:
        return None
    for _ in range(MAX_PROPERTY_DEPTH):
        if "${" not in value:
            return value
        missing = False

        def substitute(m: re.Match[str]) -> str:
            nonlocal missing
            found = lookup.get(m.group(1))
            if found is None:
                missing = True
                return m.group(0)
            return found

        value = _PROPERTY_RE.sub(substitute, value)
        if missing or len(value) > _MAX_RESOLVED_CHARS:
            return None
    return None if "${" in value else value


def _pom(text: str, wanted: AbstractSet[str]) -> list[tuple[int, str, str]]:
    text = _blank_xml_comments(text)
    properties: dict[str, str] = {}
    project: dict[str, str] = {}
    parent: dict[str, str] = {}
    pending: dict[int, dict[str, tuple[str, int]]] = {}
    coordinates: list[tuple[str, dict[str, tuple[str, int]], int]] = []
    for element in _xml_elements(text):
        parents = element.parents
        if element.text is not None and parents:
            around = parents[-1]
            top_level = parents[0].name == "project"
            if around.name in _POM_COORDINATES and element.name in _POM_FIELDS:
                pending.setdefault(around.start, {}).setdefault(element.name, (element.text.strip(), element.start))
            elif around.name == "properties" and len(parents) == 2 and top_level:
                properties.setdefault(element.raw, element.text.strip())
            elif len(parents) == 1 and top_level and element.name in _POM_FIELDS:
                project.setdefault(element.name, element.text.strip())
            elif around.name == "parent" and len(parents) == 2 and top_level and element.name in _POM_FIELDS:
                parent.setdefault(element.name, element.text.strip())
        if element.name in _POM_COORDINATES:
            coordinates.append((element.name, pending.pop(element.start, {}), element.start))
    lookup = _pom_lookup(properties, project, parent)
    found: list[tuple[int, str, str]] = []
    for kind, fields, start in coordinates:
        group = _resolved(fields["groupid"][0], lookup) if "groupid" in fields else (
            _DEFAULT_PLUGIN_GROUP if kind == "plugin" else None)
        artifact = _resolved(fields["artifactid"][0], lookup) if "artifactid" in fields else None
        if not group or not artifact or f"{group}:{artifact}" not in wanted:
            continue
        version = _resolved(fields["version"][0], lookup) if "version" in fields else None
        judged = version if version is not None and _EXACT_RE.fullmatch(version) else ""
        found.append((fields["artifactid"][1], f"{group}:{artifact}", judged))
    return found


def _pom_lookup(properties: dict[str, str], project: dict[str, str], parent: dict[str, str]) -> dict[str, str]:
    """What `${name}` resolves to in a pom: its top-level `<properties>`, then its own
    `version` and `groupId` (the parent's when it states none) as `project.*`, `pom.*`
    and the bare `${version}`, and the parent's as `project.parent.*` and `parent.*`."""
    own = {"version": project.get("version") or parent.get("version"),
           "groupId": project.get("groupid") or parent.get("groupid")}
    lookup = dict(properties)
    for prefix in ("project.", "pom.", ""):
        for field, value in own.items():
            if value and (prefix or field == "version"):
                lookup[prefix + field] = value
    for prefix in ("project.parent.", "parent."):
        for field, value in (("version", parent.get("version")), ("groupId", parent.get("groupid"))):
            if value:
                lookup[prefix + field] = value
    return lookup


# The Gradle readers' version assignments, shared with `jvm_mcp_sdk_pins`, which
# resolves its coordinates the same way. `val mcpVersion = "0.12.0"` /
# `mcpVersion = '0.12.0'` / `ext.mcp = "0.12.0"`. The old `(?:val|var|def|ext\.)?\s*([\w.]+)`
# let a match start at every character of a long word or blank run and read to its
# end, so a build file of either grew with the square of the run. A match now starts
# only where one could first succeed: at the start of a blank run (the name after it is
# read whole), at the start of a `[\w.]` run (a leading `val` / `var` / `def` / `ext.`
# is dropped from the name, as before), or at one of those words that ends a run
# (`myval x = "1"` names `x`). Every other start failed for the same reason as one of
# these, so the table is unchanged.
_ASSIGN_RE = re.compile(
    r"""(?:(?<!\s)\s+|(?<![\w.])(?:(?:val|var|def|ext\.)\s*)?|(?:val|var|def|ext\.)(?![\w.])\s*)"""
    r"""([\w.]+)\s*=\s*["']v?([\d][\w.\-]*)["']"""
)


def _versions_table(text: str) -> dict[str, str]:
    """Every `name = "1.2.3"` assignment in a Gradle build file, by name."""
    return {m.group(1): m.group(2) for m in _ASSIGN_RE.finditer(text)}


def _gradle_lookup(text: str) -> dict[str, str]:
    """`_versions_table`, each dotted name also under its last part, so `$mcpVersion`
    finds `ext.mcpVersion = '1.1.0'` (a name the table keeps whole after a newline)."""
    table = _versions_table(text)
    for name, value in list(table.items()):
        table.setdefault(name.rpartition(".")[2], value)
    return table


# `"group:artifact:version"`, its version optional (a platform or BOM sets it), a
# classifier or `@ext` after it allowed.
_GRADLE_COORDINATE_RE = re.compile(
    r"""(["'])([A-Za-z0-9_.-]{1,200}):([A-Za-z0-9_.-]{1,200})"""
    r"""(?::(\$\{[A-Za-z0-9_.]{1,128}\}|\$[A-Za-z_][A-Za-z0-9_]{0,127}|[^"'\s:@$]{1,128}))?"""
    r"""(?::[A-Za-z0-9_.-]{1,64})?(?:@[A-Za-z0-9_]{1,32})?\1"""
)
_GRADLE_MAP_RE = re.compile(
    r"""\bgroup[ \t]{0,8}[:=][ \t]{0,8}(["'])([A-Za-z0-9_.-]{1,200})\1[ \t]{0,8},[ \t]{0,8}"""
    r"""name[ \t]{0,8}[:=][ \t]{0,8}(["'])([A-Za-z0-9_.-]{1,200})\3[ \t]{0,8},[ \t]{0,8}"""
    r"""version[ \t]{0,8}[:=][ \t]{0,8}(?:(["'])([^"'\s]{1,128})\5|([A-Za-z_][A-Za-z0-9_.]{0,127}))"""
)


def _gradle_version(literal: str | None, name: str | None, table: dict[str, str]) -> str:
    """A Gradle version as a release: a literal, or a name (`$name`, `${name}` or a bare
    map-notation name) looked up in the file's assignments, the last dotted part too, as
    `jvm_mcp_sdk_pins` reads `${libs.mcp}`; "" for none, a dynamic version or one not
    set here."""
    if name:
        key = name.lstrip("${").rstrip("}")
        literal = table.get(key) or table.get(key.rpartition(".")[2])
    return literal if literal and _EXACT_RE.fullmatch(literal) else ""


_GRADLE_LINE_COMMENT_RE = re.compile(r"^[ \t]*//[^\n]*", re.M)


def _blank_gradle_comments(text: str) -> str:
    """`text` with whole-line `//` comments and `/* ... */` blocks blanked, newlines
    kept, so a commented-out dependency is not read. A `//` after code on its line is
    kept, since it may sit inside a string (`"https://..."`)."""
    return _blank_between(_GRADLE_LINE_COMMENT_RE.sub(lambda m: " " * len(m.group()), text), "/*", "*/")


def _gradle_build(text: str, wanted: AbstractSet[str]) -> list[tuple[int, str, str]]:
    text = _blank_gradle_comments(text)
    table: dict[str, str] | None = None
    found: list[tuple[int, str, str]] = []
    for pattern, groups in ((_GRADLE_COORDINATE_RE, (2, 3)), (_GRADLE_MAP_RE, (2, 4))):
        for m in pattern.finditer(text):
            name = f"{m.group(groups[0])}:{m.group(groups[1])}"
            if name not in wanted:
                continue
            if pattern is _GRADLE_COORDINATE_RE:
                token = m.group(4) or ""
                literal, named = (None, token) if token.startswith("$") else (token or None, None)
            else:
                literal, named = m.group(6), m.group(7)
            if named and table is None:
                table = _gradle_lookup(text)
            found.append((m.start(), name, _gradle_version(literal, named, table or {})))
    return found


_LINE_RE = re.compile(r"[^\n]+")
_TOML_SECTION_RE = re.compile(r"[ \t]*\[[ \t]*([A-Za-z0-9_.-]{1,64})[ \t]*\][ \t]*(?:#.*)?\r?$")
_CATALOG_KEY_RE = re.compile(r"[ \t]*([A-Za-z0-9_.-]{1,128})[ \t]*=")
_CATALOG_STRING_RE = re.compile(r'[ \t]*([A-Za-z0-9_.-]{1,128})[ \t]*=[ \t]*"([^"\n]{1,256})"')
_CATALOG_FIELD_RE = re.compile(r'\b(module|group|name|version\.ref|version|require|strictly)[ \t]*=[ \t]*"([^"\n]{1,256})"')


def _version_catalog(text: str, wanted: AbstractSet[str]) -> list[tuple[int, str, str]]:
    """`[libraries]` entries of a Gradle version catalog, one line each, with their
    `version.ref` looked up in `[versions]` wherever that section is."""
    section = ""
    versions: dict[str, str] = {}
    libraries: list[tuple[int, str, str | None, str | None]] = []  # (offset, name, version, ref)
    for line in _LINE_RE.finditer(text):
        if line.group().lstrip().startswith("#"):
            continue  # a TOML comment
        header = _TOML_SECTION_RE.match(line.group())
        if header is not None:
            section = header.group(1)
            continue
        if section == "versions":
            plain = _CATALOG_STRING_RE.match(line.group())
            if plain is not None:
                versions.setdefault(plain.group(1), plain.group(2))
                continue
            catalog_entry = _CATALOG_KEY_RE.match(line.group())
            fields = dict((m.group(1), m.group(2)) for m in _CATALOG_FIELD_RE.finditer(line.group()))
            pinned = fields.get("strictly") or fields.get("require")
            if catalog_entry is not None and pinned:
                versions.setdefault(catalog_entry.group(1), pinned)
            continue
        if section != "libraries":
            continue
        plain = _CATALOG_STRING_RE.match(line.group())
        if plain is not None:
            group, _, rest = plain.group(2).partition(":")
            artifact, _, version = rest.partition(":")
            if group and artifact:
                libraries.append((line.start(), f"{group}:{artifact}", version or None, None))
            continue
        fields = dict((m.group(1), m.group(2)) for m in _CATALOG_FIELD_RE.finditer(line.group()))
        name = fields.get("module") or (
            f"{fields['group']}:{fields['name']}" if "group" in fields and "name" in fields else None)
        if name is not None:
            libraries.append((line.start(), name, fields.get("version"), fields.get("version.ref")))
    found: list[tuple[int, str, str]] = []
    for offset, name, version, ref in libraries:
        chosen = version if version is not None else (versions.get(ref) if ref else None)
        if name in wanted:
            found.append((offset, name, chosen if chosen is not None and _EXACT_RE.fullmatch(chosen) else ""))
    return found


_GRADLE_LOCK_RE = re.compile(
    r"^[ \t]*([A-Za-z0-9_.-]{1,200}):([A-Za-z0-9_.-]{1,200}):([^\s=:#]{1,128})(?:=[^\n]*|[ \t\r]*)$", re.M)


def _gradle_lockfile(text: str, wanted: AbstractSet[str]) -> list[tuple[int, str, str]]:
    found: list[tuple[int, str, str]] = []
    for m in _GRADLE_LOCK_RE.finditer(text):
        name = f"{m.group(1)}:{m.group(2)}"
        if name in wanted:
            found.append((m.start(1), name, m.group(3)))
    return found


# ---- NuGet --------------------------------------------------------------------------------

# The elements whose `Include` and `Version` name a package, per reader, and the
# attribute naming the package in each.
_NUGET_ITEMS = {
    "csproj": ({"packagereference"}, "include"),
    "directory.packages.props": ({"packageversion", "globalpackagereference"}, "include"),
    "packages.config": ({"package"}, "id"),
}
# Child elements that carry a package item's version, the override first.
_NUGET_VERSION_FIELDS = ("versionoverride", "version")


def _nuget_items(reader: str) -> Callable[[str, AbstractSet[str]], list[tuple[int, str, str]]]:
    elements, id_attribute = _NUGET_ITEMS[reader]

    def read(text: str, wanted: AbstractSet[str]) -> list[tuple[int, str, str]]:
        text = _blank_xml_comments(text)
        pending: dict[int, dict[str, str]] = {}
        found: list[tuple[int, str, str]] = []
        for element in _xml_elements(text):
            parents = element.parents
            if (element.text is not None and parents and parents[-1].name in elements
                    and element.name in _NUGET_VERSION_FIELDS):
                pending.setdefault(parents[-1].start, {}).setdefault(element.name, element.text.strip())
                continue
            if element.name not in elements:
                continue
            attrs = _attributes(element.attrs)
            children = pending.pop(element.start, {})
            version = next((value for field in _NUGET_VERSION_FIELDS
                            for value in (attrs.get(field), children.get(field)) if value), "")
            judged = version if version and nuget_order(version) is not None else ""
            for package in (attrs.get(id_attribute) or "").split(";"):
                name = canonical_name("NuGet", package)
                if name and name in wanted:
                    found.append((element.start, name, judged))
        return found

    return read


_NUGET_RESOLVED_RE = re.compile(r'"resolved"[ \t]*:[ \t]*"([^"\\\n]{0,64})"')


def _nuget_lock(text: str, wanted: AbstractSet[str]) -> list[tuple[int, str, str]]:
    rows = _entry_versions(text, "packages.lock.json", _json_object_heads(text), _NUGET_RESOLVED_RE, wanted)
    return [(offset, canonical_name("NuGet", name), version) for offset, name, version in rows if version]


# ---- RubyGems, Packagist and Swift ------------------------------------------------------------

# A Gemfile.lock section header (`GEM`, `GIT`, `PATH`, `PLATFORMS`, `DEPENDENCIES`, ...): a line
# that starts at column 0. Each match is one line.
_LOCK_HEADER_RE = re.compile(r"^[^ \t\r\n][^\n]*", re.M)
# Bundler's spec line: four spaces, a gem name, then ` (version)` or ` (version-platform)`. A
# gem's own requirements sit six spaces in, so the name's first character fails on them.
_GEM_SPEC_RE = re.compile(r"^    ([A-Za-z0-9_.-]{1,200}) \(([0-9][^()\s]{0,127})\)[ \t]*\r?$", re.M)


def _gemfile_lock(text: str, wanted: AbstractSet[str]) -> list[tuple[int, str, str]]:
    """Each gem a `GEM` section's specs resolve, with its version, the platform dropped
    (Bundler writes no `-` in a version, so the first one starts the platform)."""
    found: list[tuple[int, str, str]] = []
    section: tuple[int, str] | None = None
    for header in itertools.chain(_LOCK_HEADER_RE.finditer(text), (None,)):
        stop = len(text) if header is None else header.start()
        if section is not None and section[1] == "GEM":
            for m in _GEM_SPEC_RE.finditer(text, section[0], stop):
                if m.group(1) in wanted:
                    found.append((m.start(1), m.group(1), m.group(2).partition("-")[0]))
        if header is not None:
            section = (header.end(), header.group().strip())
    return found


# A JSON key and its string value, each character of the value plain or escaped (PHP and
# Swift escape `/` by default), read once; an escaped value is decoded as JSON decodes it.
_COMPOSER_NAME_RE = re.compile(r'"name"[ \t\r\n]*:[ \t\r\n]*"((?:[^"\\\n]|\\[^\n]){1,256})"')
_JSON_STRING_VERSION_RE = re.compile(r'"version"[ \t\r\n]*:[ \t\r\n]*"([^"\\\n]{1,128})"')
_SWIFT_PIN_RE = re.compile(
    r'"(?:location|repositoryURL)"[ \t\r\n]*:[ \t\r\n]*"((?:[^"\\\n]|\\[^\n]){0,1024})"')


def _json_value(raw: str) -> str:
    """A JSON string's body, its escapes decoded; as written when they do not decode."""
    if "\\" not in raw:
        return raw
    try:
        decoded = loads_json(f'"{raw}"', None)
    except ValueError:
        return raw
    return decoded if isinstance(decoded, str) else raw


def _composer_lock(text: str, wanted: AbstractSet[str]) -> list[tuple[int, str, str]]:
    """Each package's name and the version written after it, up to the next `"name"`;
    an entry with no version (an author's name) is dropped."""
    heads = ((m.start(), m.end(), canonical_name("Packagist", _json_value(m.group(1))))
             for m in _COMPOSER_NAME_RE.finditer(text))
    rows = _entry_versions(text, "composer.lock", heads, _JSON_STRING_VERSION_RE, wanted)
    return [row for row in rows if row[2]]


def _package_resolved(text: str, wanted: AbstractSet[str]) -> list[tuple[int, str, str]]:
    """Each pin's repository and the version its `state` gives, up to the next pin; ""
    for a pin to a branch or a revision. A pin with an empty or local location is still
    a head, so it ends the pin before it."""
    heads = ((m.start(), m.end(), canonical_name("SwiftURL", _json_value(m.group(1))))
             for m in _SWIFT_PIN_RE.finditer(text))
    return _entry_versions(text, "package.resolved", heads, _JSON_STRING_VERSION_RE, wanted)


# ---- the dispatcher --------------------------------------------------------------------------

_READERS: dict[str, Callable[[str, AbstractSet[str]], list[tuple[int, str, str]]]] = {
    "gradle.lockfile": _gradle_lockfile,
    "packages.lock.json": _nuget_lock,
    "pom.xml": _pom,
    "build.gradle": _gradle_build,
    "libs.versions.toml": _version_catalog,
    "csproj": _nuget_items("csproj"),
    "directory.packages.props": _nuget_items("directory.packages.props"),
    "packages.config": _nuget_items("packages.config"),
    "gemfile.lock": _gemfile_lock,
    "composer.lock": _composer_lock,
    "package.resolved": _package_resolved,
}


def entries(text: str, reader: str, wanted: AbstractSet[str]) -> dict[str, list[tuple[int, str]]]:
    """canonical name -> [(line, version)] for each release of a package in `wanted`
    the file names, in file order: this module's readers for the Maven, NuGet,
    RubyGems, Packagist and Swift files, `mcp_cve_pins_2026_07._lockfile_raw_entries`
    for every other lockfile."""
    read = _READERS.get(reader)
    if read is None:
        return _lockfile_raw_entries(text, reader, wanted)
    if not wanted:
        return {}
    out: dict[str, list[tuple[int, str]]] = {}
    line, last = 1, 0
    for offset, name, version in sorted(read(text, wanted), key=lambda row: row[0]):
        line += text.count("\n", last, offset)
        last = offset
        out.setdefault(name, []).append((line, version))
    return out


__all__ = [
    "LOCKFILE_READERS",
    "MANIFEST_READERS",
    "MAX_PROPERTY_DEPTH",
    "dependency_file",
    "entries",
    "read_limit",
    "verb",
]
