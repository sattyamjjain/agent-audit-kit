"""AAK-MALICIOUS-RELEASE-001 and -002: releases published as malware.

litellm 1.107.0 was uploaded to PyPI on 21 Oct 2026 with a credential stealer
and a remote loader that ran at every Python start (OSV MAL-2026-2144), and the
same build went out as a Docker image. It passed every rule AAK had: the pins
judge ranges against a fix, and 1.107.0 sat above every floor. This module asks
the other question: is what the project declares, resolves, installs or runs a
release a source has listed as malicious? The list is the offline feed in
`agent_audit_kit.malicious_feed`; a scan never touches the network.

What it reads (outside `SKIP_DIRS`, anywhere under the root):

* A declaration that pins one version: requirements*.txt, pyproject.toml,
  Pipfile and package.json (its dependency maps and overrides, not its
  scripts), read by `_dependency_pins` as the version pins read them, and MCP
  configs, whose launches (`npx -y pkg@1.2.3`, `uvx pkg==1.2.3`, NuGet's
  `dnx Pkg@1.2.3`) `_manifest_deps` reads. A range, or no version, matches only an entry that lists
  every release of the package (a typosquat): a range does not say which
  release was installed, and the vendor's own advice after 1.107.0 was a range
  that excluded it.
* A lockfile's resolved versions: uv.lock, poetry.lock, Pipfile.lock,
  package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml and yarn.lock (v1),
  through the pin table's lockfile reader, compared whole, so 1.107.0rc1 is not
  1.107.0; and the Maven and NuGet files `_ecosystem_deps` reads: gradle.lockfile
  and packages.lock.json for what they resolve, pom.xml, Gradle build files and
  version catalogs, .csproj, Directory.Packages.props and packages.config for the
  exact versions they require, and Gemfile.lock, composer.lock and Package.resolved
  for what they resolve, each version in its registry's own order.
* An installed `<name>-<version>.dist-info` directory in a site-packages or
  dist-packages directory the `_site_packages` walk reaches, the venvs and an
  unpacked image root filesystem included.
* An image reference by digest (`repo@sha256:<64 hex>`) in a Dockerfile, a YAML
  file (compose, Kubernetes, Helm, workflows) or an MCP config. A tag alone
  (`latest`, `main-stable`, `v1.107.0`) never matches: a tag moves, a digest does
  not. A whole-repository entry (`all_tags`, for a repository an attacker owns
  outright, where every tag and digest is the payload) matches any reference to
  its repository in an image slot instead: an `image:` value, a Helm
  `repository:` beside its `tag:`, or the image of a Dockerfile FROM line, by any
  tag, by digest or bare.
* With `include_user_config` (`aak scan --include-user-config`), what the
  launchers have on disk on this host: the packages in npm's npx cache
  (`<npm cache>/_npx/<hash>/node_modules/<name>/package.json`) and the
  `<name>-<version>.dist-info` directories of uv's cached tool environments
  (`<uv cache>/environments-v*/`, the venvs `uvx` runs in). A cached release the
  feed lists is reported as an installed one: it is what the launcher ran.

AAK-MALICIOUS-RELEASE-002 asks what -001 cannot. Most MCP configs launch a
package with no version (`npx -y local-commander-agent`), and a launch without
one runs whichever release the registry, or the launcher's cache, hands it. On
31 Oct 2026 GitHub and OSV listed local-commander-agent 0.3.52, an MCP bridge,
as malware (GHSA-7j62-5j84-72fv, MAL-2026-18425), and such a launch passed with
a LOW "no version pin". -001 cannot report it, since nothing says which release
ran; -002 reports the launch of a package that has any version-specific entry
(an every-version entry is -001's), unless its range admits none of the listed
releases. The engine then stands AAK-SUPPLY-001 and AAK-MCP-007 down on the same
launch, so it is reported once.
"""

from __future__ import annotations

import functools
import os
import re
from pathlib import Path
from typing import Callable, Iterator

from agent_audit_kit import surfaces
from agent_audit_kit.malicious_feed import (
    Feed,
    GitRelease,
    Image,
    Release,
    canonical_repository,
    load_feed,
    version_order,
)
from agent_audit_kit.models import Finding

from ._dependency_pins import read_manifest, read_text
from ._ecosystem_deps import dependency_file, entries, read_limit, verb
from ._helpers import (
    MCP_SERVER_KEYS, find_line_numbers, kept_dirs, make_finding, read_text_capped, shown_path, strip_jsonc,
)
from ._launcher_caches import metadata_version_line, npm_cache_dir, npx_cached, resolved, uv_cache_dir, uv_cached
from ._launchers import is_registry_spec, launch_head, nuget_exact
from ._manifest_deps import (
    MAX_MANIFEST_BYTES,
    Declaration,
    declaration_lines,
    declarations,
    mcp_config_declarations,
)
from ._mcp_dialects import McpFile
from ._mcp_dialects import load as load_mcp_config
from ._site_packages import site_entries, site_package_dirs
from ._versions import exact_version, interval_spans, intersect, parse_range, parse_version
from .container_image_pins import _COMMENT_RE, _IMAGE_KEY_RE, _helm_refs, _in_image_slot, _kind

_RULE = "AAK-MALICIOUS-RELEASE-001"
_RULE_UNPINNED = "AAK-MALICIOUS-RELEASE-002"
# How many listed versions an AAK-MALICIOUS-RELEASE-002 finding names per entry.
_SHOWN_VERSIONS = 10

# File names matched at every depth, not discovery.MCP_SERVER_CONFIGS' root paths (its `mcp.json` ones match).
_MANIFEST_NAMES = frozenset({"pyproject.toml", "pipfile", "package.json", ".mcp.json", "mcp.json",
                             "claude_desktop_config.json"})
# Lockfile name -> (registry, the name `_lockfile_raw_entries` reads it under).
_LOCKFILES = {
    "uv.lock": ("PyPI", "uv.lock"),
    "poetry.lock": ("PyPI", "poetry.lock"),
    "pipfile.lock": ("PyPI", "pipfile.lock"),
    "package-lock.json": ("npm", "package-lock.json"),
    "npm-shrinkwrap.json": ("npm", "package-lock.json"),
    "pnpm-lock.yaml": ("npm", "pnpm-lock.yaml"),
    "yarn.lock": ("npm", "yarn.lock"),
    # Matched against the feed's crates.io and Go entries (MAL-2026-18776, env-test-guard), through
    # the readers AAK-KNOWN-VULN-001 uses; go.sum is not read.
    "go.mod": ("Go", "go.mod"),
    "cargo.lock": ("crates.io", "cargo.lock"),
}
_REGISTRY = {"py": "PyPI", "js": "npm", "nuget": "NuGet"}


def dependency_kind(path: Path) -> tuple[str, str] | None:
    """(registry, reader) for a file whose versions the feeds are matched against: a
    lockfile in `_LOCKFILES`, or a file `_ecosystem_deps` reads (a gradle.lockfile,
    packages.lock.json, pom.xml, Gradle build file or catalog, .csproj,
    Directory.Packages.props, packages.config, Gemfile.lock, composer.lock or
    Package.resolved)."""
    found = _LOCKFILES.get(path.name.lower())
    return found if found is not None else dependency_file(path.name, path.parent.name)
_IMAGE_FILE_BYTES = 2_000_000
_DIGEST_RE = re.compile(r"@(sha256:[0-9a-f]{64})(?![0-9a-f])", re.I)
# `_COMMENT_RE` with `^` at every line start, so a search begun at one finds a `#` there.
_LINE_COMMENT_RE = re.compile(_COMMENT_RE.pattern, re.M)
# How far before a digest the reference it ends is looked for, and quoted from.
_REF_WINDOW = 256
_OPERATOR_RE = re.compile(r"^\s*(?:===|==|=)?\s*")
# How `Release.describe` words what an entry lists.
_LISTS = "which lists "
_EVERY_RELEASE = "every release of "
# What ends an image reference on its left: the characters `_image_findings` stops at,
# plus the flow-collection openers and the comma of a YAML or JSON list.
_REF_DELIMITERS = " \t\"'=,[{("
# A reference's tag, digest or template after the repository name, as written: a
# `${TAG}` or `{{ .Values.tag }}` is kept whole, while a bare `}` closes a flow mapping.
_REF_REST_RE = re.compile(r"(?:\$\{[^}\s\"']{0,64}\}|\{\{[^}\"'\n]{0,64}\}\}|[^\s\"',\]{}#]){0,256}")


def _is_manifest(name: str) -> bool:
    low = name.lower()
    return (
        low in _MANIFEST_NAMES
        or (low.startswith("requirements") and low.endswith(".txt"))
        or low.endswith((".mcp.yaml", ".mcp.yml", ".mcp.json"))
    )


def _files(project_root: Path) -> Iterator[tuple[Path, str]]:
    """(file, kind) for every manifest, lockfile and image-reference file.

    An MCP config in another client's dialect is kind `mcp-dialect`: each client's
    own file at the root (Zed's, OpenCode's, Amp's, a Continue block, Goose's, VS
    Code's settings) and a Gemini CLI extension, MCPB manifest or bundle, or MCP
    Registry `server.json` at any depth, which `_dialect_findings` reads through
    `_mcp_dialects`. A JSON `mcp.json` stays a manifest, read whole as before.
    """
    at_root = set(surfaces.mcp_config_files(project_root, reach="root"))
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if dependency_kind(path) is not None:
                yield path, "lockfile"
            elif _is_manifest(name):
                yield path, "manifest"
            elif path in at_root or _dialect_name(name):
                yield path, "mcp-dialect"
            if _kind(name) is not None:
                yield path, "image"


#: The publisher and extension manifests read at any depth (`surfaces.mcp_config_files`).
_DIALECT_NAMES = frozenset({"gemini-extension.json", "manifest.json", "server.json"})


def _dialect_name(name: str) -> bool:
    return name in _DIALECT_NAMES or name.endswith(".mcpb")


def exact_pin(declaration: Declaration) -> str | None:
    """The one version a declaration pins, as written, or None for a range or
    no version. Exactness is judged by the pin table's range reader, and a dnx
    launch's NuGet version by `nuget_exact`."""
    if declaration.dialect == "nuget":
        return nuget_exact(declaration.version)
    spans = parse_range(declaration.version, declaration.dialect)
    if spans is None or exact_version(spans) is None:
        return None
    return _OPERATOR_RE.sub("", declaration.version).strip() or None


def listed_release(evidence: str) -> tuple[str, str | None] | None:
    """The (name, version) an AAK-MALICIOUS-RELEASE-001 finding reports, version
    None for an entry listing every release; None for a finding that names no
    package, such as an image digest. Every package finding ends in
    `Release.describe` and `_feed_note`, after the free text of a declaration, so
    the last `which lists` is the feed's own. A git finding (`_git_findings`) names
    the dependency it installs, with version None: whatever release the lockfile
    gives it, it is the listed commit. `engine.run_scan` reads this to stand the
    older table rules down on a release this rule reports."""
    start = evidence.rfind(_LISTS)
    if start < 0:
        git = _GIT_EVIDENCE_RE.search(evidence)
        return (git.group(1), None) if git else None
    tail = evidence[start + len(_LISTS):]
    ends = [i for i in (tail.find(" ("), tail.find(". Feed:")) if i >= 0]
    listed = tail[:min(ends)] if ends else tail
    if listed.startswith(_EVERY_RELEASE):
        return listed[len(_EVERY_RELEASE):], None
    name, _, version = listed.rpartition(" ")
    return (name, version) if name else None


def _feed_note(feed: Feed, release_url: str) -> str:
    where = f" ({release_url})" if release_url else ""
    return (
        f"{where}. Feed: the {feed.origin} copy generated {feed.generated_at}. Treat an "
        "environment that installed it as compromised."
    )


def _declared(path: Path) -> tuple[tuple[Declaration, ...], Callable[[Declaration], int | None]] | None:
    """A file's declarations and where each is written.

    A dependency manifest is read through `_dependency_pins.read_manifest`,
    shared with the version pins, which leaves out a package.json's `scripts`.
    An MCP config is read whole, so its launches (`npx -y pkg@1.2.3`) count.
    """
    name = path.name.lower()
    if name.endswith((".json", ".yaml", ".yml")) and name != "package.json":
        text = read_text(path, MAX_MANIFEST_BYTES)
        if text is None:
            return None
        return tuple(declarations(path, text)), declaration_lines(path, text)
    manifest = read_manifest(path)
    if manifest is None:
        return None
    return manifest.declarations, manifest.line_of


def _dialect_declared(config: McpFile) -> tuple[tuple[Declaration, ...], Callable[[Declaration], int | None]]:
    """The launches of a config in another client's dialect, and where each is written.

    Each server map is read in the `.mcp.json` shape (`_mcp_dialects`) and its
    launches taken as `mcp_config_declarations` takes a `.mcp.json`'s, under the
    servers' own names, so AAK-MALICIOUS-RELEASE-002 names the launch
    AAK-SUPPLY-001 does. A launch's line is the line of its word as the file
    writes it, else its server's (a Registry package's built `pkg@version`); a
    bundle's launches have none.
    """
    found: list[Declaration] = []
    words: dict[Declaration, str] = {}
    for smap in config.maps:
        servers = {name: server for name, server in smap.servers.items() if isinstance(server, dict)}
        for declaration in mcp_config_declarations({"mcpServers": servers}):
            found.append(declaration)
            words[declaration] = _declared_word(servers, declaration.path)
    keys = {d: config.key(words[d]) for d in found}
    anchors = {d: config.anchor(str(d.path[1])) for d in found if len(d.path) > 1}
    lines = find_line_numbers(config.text, [*keys.values(), *anchors.values()]) if config.text else {}

    def line_of(declaration: Declaration) -> int | None:
        if not config.text:
            return None
        line = lines.get(keys.get(declaration, ""))
        return line if line is not None else lines.get(anchors.get(declaration, ""))

    return tuple(found), line_of


def _declared_word(servers: dict, path: tuple[str | int, ...]) -> str:
    """The word of a server's command line a declaration's path points at."""
    if len(path) < 3 or not isinstance(servers.get(path[1]), dict):
        return ""
    value: object = servers[path[1]].get(str(path[2]))
    if len(path) > 3 and isinstance(value, list) and isinstance(path[3], int) and path[3] < len(value):
        value = value[path[3]]
    return value if isinstance(value, str) else ""


def _dialect_findings(path: Path, rel: str, feed: Feed) -> list[Finding] | None:
    """`_manifest_findings` for a config in another client's dialect; None when the
    file is no MCP config to read (a `manifest.json` of another program)."""
    config = load_mcp_config(path)
    if config is None:
        return None
    return _manifest_findings(path, rel, feed, _dialect_declared(config))


def _manifest_findings(
    path: Path,
    rel: str,
    feed: Feed,
    declared: tuple[tuple[Declaration, ...], Callable[[Declaration], int | None]] | None = None,
) -> list[Finding]:
    declared = declared if declared is not None else _declared(path)
    if declared is None:
        return []
    found, line_of = declared
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for declaration in found:
        ecosystem = _REGISTRY.get(declaration.ecosystem or "")
        if ecosystem is None:
            continue  # a program run by name names no registry
        version = exact_pin(declaration)
        matched = feed.match(ecosystem, declaration.name, version)
        for release in matched:
            key = (release.id, declaration.text)
            if key in seen:
                continue
            seen.add(key)
            findings.append(make_finding(
                _RULE, rel,
                f"`{declaration.text}` in {path.name} installs a malicious release: "
                f"{release.describe(version)}{_feed_note(feed, release.url)}",
                line_of(declaration),
            ))
        if matched or version is not None or declaration.kind != "launch":
            continue
        listed = _unpinned_risk(declaration, feed.releases(ecosystem, declaration.name))
        # One finding per launch: two servers launching one package are two launches,
        # and each is the launch AAK-SUPPLY-001 reports under its own server name.
        key = (_RULE_UNPINNED, repr((declaration.text, declaration.spec, declaration.path[:2])))
        if listed and key not in seen:
            seen.add(key)
            findings.append(make_finding(
                _RULE_UNPINNED, rel, _unpinned_evidence(declaration, path.name, listed, feed),
                line_of(declaration),
            ))
    if feed.git_releases:
        text = read_text(path, MAX_MANIFEST_BYTES)
        if text is not None:
            findings.extend(_git_findings(path, rel, text, feed))
    return findings


def _is_registry_launch(declaration: Declaration) -> bool:
    """Does the launch fetch from the registry, not a git URL or a path?"""
    return is_registry_spec(declaration.ecosystem, declaration.spec)


def _unpinned_risk(declaration: Declaration, releases: tuple[Release, ...]) -> list[Release]:
    """The version-specific entries an unpinned launch could install a release of.

    An every-version entry is AAK-MALICIOUS-RELEASE-001's and is not counted.
    A launch with no version, a tag (`@latest`) or a range the version reader
    cannot read could install any release; a readable range only those it
    admits, read on release triples as the pin table reads ranges. A listed
    version that is not a release triple counts as admitted.
    """
    specific = [r for r in releases if not r.all_versions]
    if not specific or not _is_registry_launch(declaration):
        return []
    spans = parse_range(declaration.version, declaration.dialect) if declaration.version.strip() else None
    if spans is None:
        return specific
    admitted: list[Release] = []
    for release in specific:
        listed = release.listed or tuple(release.versions)
        unreadable = any(parse_version(v) is None for v in listed)
        bad = interval_spans(((r.introduced, r.fixed, r.last_affected) for r in release.ranges), listed)
        if unreadable or intersect(spans, bad):
            admitted.append(release)
    return admitted


def _shown_versions(release: Release) -> str:
    listed = sorted(release.listed or tuple(release.versions),
                    key=lambda v: (version_order(release.ecosystem, v) is None,
                                   version_order(release.ecosystem, v) or (), v))
    ranges = [
        ">= " + r.introduced + (f", < {r.fixed}" if r.fixed else f", <= {r.last_affected}" if r.last_affected else "")
        for r in release.ranges
    ]
    shown = listed[:_SHOWN_VERSIONS] + ranges
    more = len(listed) - _SHOWN_VERSIONS
    return ", ".join(shown) + (f" and {more} more" if more > 0 else "")


def _unpinned_evidence(declaration: Declaration, file_name: str, releases: list[Release], feed: Feed) -> str:
    """The evidence of AAK-MALICIOUS-RELEASE-002. It opens with the launch's
    `launch_head` when the launch belongs to a server of a top-level server map,
    the key `engine.run_scan` stands AAK-SUPPLY-001 and AAK-MCP-007 down by."""
    path = declaration.path
    # A server of a top-level map, the servers AAK-SUPPLY-001 reads and names.
    if len(path) >= 2 and path[0] in MCP_SERVER_KEYS and isinstance(path[1], str) and declaration.spec:
        head = f"{launch_head(path[1], declaration.spec)} is launched by `{declaration.text}` in {file_name}"
    else:
        head = f"`{declaration.text}` in {file_name} is a launch"
    listing = "; ".join(
        f"{r.id}{' (' + ', '.join(r.aliases) + ')' if r.aliases else ''} lists {r.name} {_shown_versions(r)}"
        f"{' (' + r.url + ')' if r.url else ''}"
        for r in releases
    )
    return (
        f"{head} {unpinned_state(declaration, 'a listed release')}, and the malicious-release feed "
        f"lists releases of {declaration.name}: {listing}. "
        "An unpinned launch runs whichever release the registry or the launcher's cache hands it. "
        f"Pin a release outside the list, and {cache_advice(declaration)}. "
        f"Feed: the {feed.origin} copy generated {feed.generated_at}."
    )


def unpinned_state(declaration: Declaration, admitted: str) -> str:
    """How an unpinned launch's evidence says what it pins: nothing, or a range
    that admits `admitted`. A dnx launch's NuGet range or floating version is not
    read (`_versions.parse_range`), so it counts as admitting any release."""
    version = declaration.version.strip()
    if not version:
        return "with no version pinned"
    if declaration.dialect == "nuget":
        return f"pinned only to `{version}`, a NuGet range or floating version AAK does not read, so any release counts"
    return f"pinned only to `{version}`, which admits {admitted}"


def cache_advice(declaration: Declaration) -> str:
    """Where to look for a release the launcher already fetched: AAK reads npx's
    and uv's caches (`--include-user-config`), not the NuGet packages folder dnx
    runs a tool from."""
    if declaration.ecosystem == "nuget":
        return ("check the NuGet packages folder dnx runs it from (`dotnet nuget locals global-packages "
                "--list` prints it), which AAK does not read")
    return "check the launcher cache (`aak scan --include-user-config` reads npx's and uv's)"


def _lockfile_findings(path: Path, rel: str, feed: Feed) -> list[Finding]:
    kind = dependency_kind(path)
    if kind is None:
        return []
    ecosystem, reader_name = kind
    wanted = feed.names(ecosystem)
    if not wanted and not feed.git_releases:
        return []
    text = read_text(path, read_limit(reader_name))
    if text is None:
        return []
    findings: list[Finding] = _git_findings(path, rel, text, feed)
    if not wanted:
        return findings
    # A go.mod's `require` or a manifest's version states what the build asks for, which
    # it may raise, so it "requires" a version where a lockfile "resolves" one (as
    # AAK-KNOWN-VULN-001 words it).
    said = verb(reader_name)
    for name, rows in sorted(entries(text, reader_name, wanted).items()):
        reported: set[str] = set()
        for line, version in rows:
            # One finding per release the lockfile resolves, at its first entry: a
            # lockfile repeating one entry 300,000 times made 300,000 findings.
            if version in reported:
                continue
            reported.add(version)
            for release in feed.match(ecosystem, name, version or None):
                findings.append(make_finding(
                    _RULE, rel,
                    f"{path.name} {said} {name}{' ' + version if version else ''}, a malicious release: "
                    f"{release.describe(version)}{_feed_note(feed, release.url)}",
                    line,
                ))
    return findings


# --- installs from a git commit a feed `git` entry lists ----------------------------------
#
# Read over the text of the files the two passes above already read (requirements*.txt,
# pyproject.toml, package.json, the MCP configs, uv.lock, poetry.lock, package-lock.json),
# and only for the repositories the feed lists, so a project naming none costs one
# search per listed repository. Shapes, confirmed against each tool's docs or a lockfile
# it wrote: PEP 508 `name @ git+https://host/owner/repo(.git)@<ref>` (pip, uv, Poetry,
# and `uvx --from` / `pip install` in a launch); npm `github:owner/repo#<ref>`,
# `owner/repo#<ref>` and `git+https://...#<ref>` (package.json and npx); `[tool.uv.sources]`
# and `[tool.poetry.dependencies]` inline tables `{ git = "...", rev|tag|branch = "..." }`;
# uv.lock `source = { git = "https://host/owner/repo?rev=<ref>#<commit>" }`; poetry.lock
# `[package.source]` `url` with `reference` and `resolved_reference`; package-lock.json
# `"resolved": "git+ssh://git@host/owner/repo.git#<commit>"`. Every look around a match
# is bounded, so a minified file naming a repository many times stays linear.

# A git ref as these files write one: a tag, a branch or a hex commit.
_GIT_REF_RE = re.compile(r"[A-Za-z0-9._/-]{1,200}")
# `?rev=<ref>`, `?tag=<ref>` or `?branch=<ref>` in a uv.lock or requires-dist git URL.
_GIT_QUERY_RE = re.compile(r"(?:^|&)(?:rev|tag|branch)=([A-Za-z0-9._/-]{1,200})")
# The ref keys of a TOML inline table on the URL's line.
_TOML_REF_RE = re.compile(r"\b(?:rev|tag|branch)\s*=\s*[\"']([^\"'\n]{1,200})[\"']")
# poetry.lock's resolved commit first, then the reference it was asked for.
_POETRY_REF_RE = re.compile(r"^(resolved_reference|reference)\s*=\s*\"([^\"\n]{1,200})\"", re.M)
# What ends a reference token, read back from the repository name to the token's start
# (`--from=git+...` starts after its `=`), and what ends the ref read forward from it.
_GIT_TOKEN_STOPS = frozenset(" \t\r\n\"'=,[]{}()<>")
_GIT_SHOWN_STOPS = frozenset(" \t\r\n\"',[]{}()<>;")
# A `name = { git = "` inline-table key, matched from the line's start only.
_INLINE_TABLE_NAME_RE = re.compile(r"\s*\"?([A-Za-z0-9][A-Za-z0-9._-]{0,213})\"?\s*=\s*\{[^}\n]{0,200}\bgit\s*=\s*[\"']$")
# The characters of a package name, as PEP 508 and npm (scope aside) spell one.
_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
# How far around a match each look reads.
_GIT_LINE = 400
_GIT_BACK = 2_000
_GIT_TABLE = 1_000
# The git wording `listed_release` reads: `installs <dependency> from <repository> at`.
_GIT_EVIDENCE_RE = re.compile(r" installs (\S+) from (\S+/\S+/\S+) at `")


def _git_form(lowered: str, start: int, host: str) -> str | None:
    """How the repository name at `start` is written: "url" after its host (a URL or
    scp-like `git@host:`), "shorthand" after npm's `github:`, "bare" just after a quote
    (npm's `owner/repo#ref`, which needs a `#ref`), or None for anything else."""
    before = lowered[max(0, start - len(host) - 2):start]
    if before.endswith((host + "/", host + ":")):
        edge = start - len(host) - 2
        return "url" if edge < 0 or lowered[edge] in "/@\"' \t\n=" else None
    if host == "github.com" and lowered[max(0, start - 7):start] == "github:":
        return "shorthand"
    if host == "github.com" and start > 0 and lowered[start - 1] in "\"'":
        return "bare"
    return None


def _git_refs(text: str, end: int, form: str, poetry: bool) -> list[str]:
    """The refs written for the repository name that ends at `end`, the most exact
    first (a lockfile's resolved commit before the ref it was asked for)."""
    mark = text[end:end + 1]
    if mark == "@" and form == "url":
        m = _GIT_REF_RE.match(text, end + 1)
        return [m.group()] if m else []
    if mark == "#":
        m = _GIT_REF_RE.match(text, end + 1)
        return [m.group()] if m and text[m.end():m.end() + 1] != "=" else []  # not `#egg=`
    if form == "bare":
        return []
    if mark == "?":
        query = text[end + 1:end + 1 + _GIT_LINE]
        cut = next((i for i, ch in enumerate(query) if ch == "#" or ch in _GIT_SHOWN_STOPS), len(query))
        refs = [m.group(1) for m in _GIT_QUERY_RE.finditer(query[:cut])]
        if query[cut:cut + 1] == "#":
            m = _GIT_REF_RE.match(query, cut + 1)
            if m:
                refs.insert(0, m.group())
        return refs
    stop = text.find("\n", end, end + _GIT_LINE)
    refs = [m.group(1) for m in _TOML_REF_RE.finditer(text, end, stop if stop >= 0 else end + _GIT_LINE)]
    if poetry and not refs:
        table = text[end:end + _GIT_TABLE]
        cut = min((i for i in (table.find("\n["), table.find("\n\n")) if i >= 0), default=len(table))
        found = dict((m.group(1), m.group(2)) for m in _POETRY_REF_RE.finditer(table[:cut]))
        refs = [found[key] for key in ("resolved_reference", "reference") if key in found]
    return refs


def _name_before(text: str, end: int) -> str | None:
    """The package name that ends at `end`, read backwards: no pattern search, so a
    long line costs one pass however it is crafted."""
    start = end
    while start > max(0, end - 214) and text[start - 1] in _NAME_CHARS:
        start -= 1
    name = text[start:end]
    return name if name and name[0].isalnum() else None


def _git_dependency(text: str, token_start: int, line_start: int, path: Path) -> str | None:
    """The dependency a reference installs, where its file says so near it."""
    name = path.name.lower()
    back = max(0, token_start - _GIT_BACK)
    # A lockfile names the package in its own block or table, above the resolved
    # source (`"resolved": "..."`, `source = { git = "..." }`), whose key is no name.
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        at = text.rfind("node_modules/", back, token_start)
        if at >= 0:
            close = text.find('"', at, at + 260)
            return text[at + len("node_modules/"):close] or None if close >= 0 else None
    elif name in ("uv.lock", "poetry.lock"):
        at = text.rfind('\nname = "', back, token_start)
        if at < 0:
            return None
        close = text.find('"', at + 9, at + 9 + 215)
        return text[at + 9:close] or None if close >= 0 else None
    prefix = text[line_start:token_start].rstrip()
    if prefix.endswith("@"):                              # PEP 508 `name[extra] @ git+...`
        head = prefix[:-1].rstrip()
        if head.endswith("]"):
            bracket = head.rfind("[", max(0, len(head) - 200))
            head = head[:bracket].rstrip() if bracket >= 0 else ""
        return _name_before(head, len(head))
    if prefix.endswith(('"', "'")):                       # a JSON key: `"name": "`
        head = prefix[:-1].rstrip()
        if head.endswith(":"):
            key = head[:-1].rstrip()
            if key.endswith('"'):
                opened = key.rfind('"', max(0, len(key) - 216), len(key) - 1)
                found = key[opened + 1:-1] if opened >= 0 else ""
                if found and found not in ("resolved", "version", "source") and '"' not in found:
                    return found
    m = _INLINE_TABLE_NAME_RE.match(text[line_start:token_start][-_GIT_LINE:])
    return m.group(1) if m else None


def _git_evidence(shown: str, file_name: str, dependency: str | None, entry: GitRelease, ref: str, hit: str,
                  feed: Feed) -> str:
    if hit in entry.commits:
        what = (f"the listed commit {hit}" if hit.startswith(ref.lower()) and len(ref) < len(hit)
                else "a listed commit")
    else:
        what = f"the tag {hit}, which the repository deleted, so it resolves only from a cache, a mirror or a fork"
    installs = f"{dependency} from {entry.repository}" if dependency else entry.repository
    return (
        f"`{shown}` in {file_name} installs {installs} at `{ref}`, {what}: the feed's {entry.id} names it "
        f"malicious{_feed_note(feed, entry.url)}"
    )


def _git_findings(path: Path, rel: str, text: str, feed: Feed) -> list[Finding]:
    """AAK-MALICIOUS-RELEASE-001 on each reference that installs a commit, or a deleted
    tag, a feed `git` entry lists (`Feed.git`). A reference on a comment line, one
    whose ref is a live tag, a branch or a prefix under seven characters, and an
    archive URL (`.../archive/<sha>.zip`) are not matched."""
    if not feed.git_releases:
        return []
    lowered = text.lower()
    poetry = path.name.lower() == "poetry.lock"
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for repository, rows in sorted(feed.git_releases.items()):
        host, owner_repo = repository.split("/", 1)
        counted, counted_line = 0, 1  # lines counted up to `counted`, from the last match on
        for m in re.finditer(re.escape(owner_repo), lowered):
            start, end = m.start(), m.end()
            if lowered.startswith(".git", end):
                end += 4
            after = lowered[end:end + 1]
            if after and after not in "@#?" and after not in _GIT_TOKEN_STOPS:
                continue  # a longer name (`owner/repo-x`) or a path inside the repository
            form = _git_form(lowered, start, host)
            if form is None:
                continue
            line_start = text.rfind("\n", max(0, start - _GIT_LINE), start) + 1
            if text[line_start:start].lstrip().startswith(("#", "//")):
                continue
            token_start = start
            while token_start > line_start and text[token_start - 1] not in _GIT_TOKEN_STOPS:
                token_start -= 1
            for ref in _git_refs(text, end, form, poetry):
                entry = next((row for row in rows if row.resolve(ref) is not None), None)
                if entry is None:
                    continue
                counted_line += text.count("\n", counted, start)
                counted, line = start, counted_line
                if (entry.id, line) in seen:
                    break
                seen.add((entry.id, line))
                hit = entry.resolve(ref) or ref
                tail, limit = end, min(len(text), end + 256)
                if text[end:end + 1] in ("@", "#", "?"):
                    while tail < limit and text[tail] not in _GIT_SHOWN_STOPS:
                        tail += 1
                shown = text[token_start:tail][-256:]
                shown = re.sub(r"//[^/@\s:]+:[^/@\s]+@", "//", shown)  # never a password in evidence
                dependency = _git_dependency(text, token_start, line_start, path)
                findings.append(make_finding(
                    _RULE, rel, _git_evidence(shown, path.name, dependency, entry, ref, hit, feed), line,
                ))
                break
    return findings


# The `Version:` line of a dist-info METADATA (known_vulns and mcp_codeexec_sandbox import it).
_version_line = metadata_version_line


def _listed_dist_infos(site_dir: Path, feed: Feed) -> Iterator[tuple[Path, str, str, list[Release]]]:
    """(dist-info directory, name, version, entries) for each installed release
    in one site-packages directory that the feed lists."""
    for entry in site_entries(site_dir):
        if not entry.name.endswith(".dist-info") or not entry.is_dir(follow_symlinks=False):
            continue
        name, sep, version = entry.name[: -len(".dist-info")].rpartition("-")
        if not sep or not name or not version:
            continue
        releases = feed.match("PyPI", name, version)
        if releases:
            yield Path(entry.path), name, version, releases


def _installed_findings(project_root: Path, feed: Feed, scanned: set[str], reported: set[Path]) -> list[Finding]:
    findings: list[Finding] = []
    for site_dir in site_package_dirs(project_root):
        for directory, name, version, releases in _listed_dist_infos(site_dir, feed):
            reported.add(resolved(directory))
            metadata = directory / "METADATA"
            where = metadata if metadata.is_file() else directory
            rel = where.relative_to(project_root).as_posix()
            scanned.add(rel)
            line = _version_line(metadata) if where is metadata else None
            for release in releases:
                findings.append(make_finding(
                    _RULE, rel,
                    f"`{directory.relative_to(project_root).as_posix()}` is an installed "
                    f"{name} {version}, a malicious release: {release.describe(version)}"
                    f"{_feed_note(feed, release.url)}",
                    line,
                ))
    return findings


# ---- the launchers' caches on this host (include_user_config) --------------------------
#
# Where npx and uv keep what they fetched, and how a cache is walked, live in
# `_launcher_caches`, shared with AAK-KNOWN-VULN-001; this module decides what a
# cached release means against the malicious-release feed.


def _npx_cache_findings(feed: Feed, scanned: set[str]) -> list[Finding]:
    """Releases the feed lists in npm's npx cache: npx installs a launched package
    and its dependencies into `<cache>/_npx/<hash>/node_modules/` and runs it from there."""
    findings: list[Finding] = []
    for cached in npx_cached(feed.names("npm")):
        releases = feed.match("npm", cached.name, cached.version)
        if not releases:
            continue
        shown = cached.where.as_posix()
        scanned.add(shown)
        for release in releases:
            findings.append(make_finding(
                _RULE, shown,
                f"npx cache at {cached.directory.as_posix()} holds {cached.name} {cached.version}, a malicious "
                f"release: {release.describe(cached.version)}{_feed_note(feed, release.url)}",
                cached.line,
            ))
    return findings


def _uv_cache_findings(feed: Feed, scanned: set[str], reported: set[Path]) -> list[Finding]:
    """Releases the feed lists in uv's cached tool environments: `uvx` runs a tool
    in a venv it keeps at `<cache>/environments-v*/<hash>/<hash>`, a link into
    the cache's `archive-v0/` on uv 0.9."""
    findings: list[Finding] = []
    for cached in uv_cached(feed.names("PyPI")):
        if cached.real in reported:
            continue  # the scan root holds this environment, and reported it
        releases = feed.match("PyPI", cached.name, cached.version)
        if not releases:
            continue
        shown = cached.where.as_posix()
        scanned.add(shown)
        for release in releases:
            findings.append(make_finding(
                _RULE, shown,
                f"uvx cache at {cached.directory.as_posix()} holds {cached.name} {cached.version}, a "
                f"malicious release: {release.describe(cached.version)}{_feed_note(feed, release.url)}",
                cached.line,
            ))
    return findings


def _image_findings(path: Path, rel: str, feed: Feed) -> list[Finding]:
    try:
        text = read_text_capped(path, _IMAGE_FILE_BYTES, errors="replace")
    except OSError:
        return []
    is_json = path.name.lower().endswith(".json")
    if is_json:
        try:
            text = strip_jsonc(text)
        except ValueError:
            return []
    findings: list[Finding] = []
    # One pass: the line, its start and its first comment marker are carried from one
    # listed digest to the next. Each used to look back to the start of its line and of
    # the file and quote everything before it on the line: 27,000 of them on one 2 MB
    # line ran past two minutes, and 108 KB of them made 82 MB of evidence.
    line, last, line_start = 1, 0, 0
    comment_for, comment_at = -1, -1  # the line start the marker was read for, and where it ends
    for m in _DIGEST_RE.finditer(text):
        image = feed.image(m.group(1))
        if image is None:
            continue
        start = m.start()
        newlines = text.count("\n", last, start)
        if newlines:
            line += newlines
            line_start = text.rfind("\n", last, start) + 1
        last = start
        if not is_json:
            if comment_for != line_start:
                line_end = text.find("\n", line_start)
                marker = _LINE_COMMENT_RE.search(text, line_start, len(text) if line_end < 0 else line_end)
                comment_for, comment_at = line_start, -1 if marker is None else marker.end()
            if 0 <= comment_at <= start:
                continue
        lo = max(line_start, start - _REF_WINDOW)
        stop = max(text.rfind(c, lo, start) for c in " \t\"'=")
        ref_start = lo if stop < 0 else stop + 1
        shown = ("…" if stop < 0 and lo > line_start else "") + text[ref_start:start] + m.group(0)
        findings.append(make_finding(
            _RULE, rel,
            f"`{shown}` runs image {m.group(1)}, which {image.id} lists as a malicious "
            f"{image.image} build (tags it was published under: {', '.join(image.tags)})"
            f"{f' ({image.url})' if image.url else ''}. Feed: the {feed.origin} copy generated "
            f"{feed.generated_at}. Treat a host or cluster that ran it as compromised.",
            line,
        ))
    if not is_json:
        findings.extend(_repository_findings(path, text, rel, feed))
    return findings


def _repository_needle(key: str) -> str:
    """The text every reference to a canonical repository contains: its path
    without the registry, which a reference may spell several ways or leave out,
    and without Docker Hub's `library/`, which a reference usually leaves out."""
    registry, _, path = key.partition("/")
    if registry == "docker.io" and path.startswith("library/") and path.count("/") == 1:
        return path[len("library/"):]
    return path


@functools.lru_cache(maxsize=4)
def _repository_pattern(keys: tuple[str, ...]) -> re.Pattern[str]:
    """One pattern for every whole-repository entry's needle, bounded on both
    sides as `container_image_pins._ref_re` bounds an image: nothing of a name may
    come before it (`nottomicdd/artex`), except the `/` a registry ends with, and
    nothing of a longer name after it (`tomicdd/artex-pro`, `tomicdd/artex/x`)."""
    needles = sorted({_repository_needle(key) for key in keys}, key=lambda n: (-len(n), n))
    return re.compile(r"(?<![\w.-])(?:" + "|".join(map(re.escape, needles)) + r")(?![\w./-])", re.I)


def _repository_message(shown: str, image: Image, feed: Feed) -> str:
    return (
        f"`{shown}` runs {image.image}, which {image.id} lists as a repository that ships "
        f"only malicious builds{f' ({image.url})' if image.url else ''}. Feed: the "
        f"{feed.origin} copy generated {feed.generated_at}. Treat a host that ran it as "
        "compromised."
    )


def _repository_findings(path: Path, text: str, rel: str, feed: Feed) -> list[Finding]:
    """References to a whole-repository (`all_tags`) entry's repository, by any tag,
    by digest or bare, in an image slot of a Dockerfile or YAML file.

    `text` is the file `_image_findings` already read, under the same cap. A slot is
    what `container_image_pins._in_image_slot` reads from the line before the
    reference (an `image:` value, or the image of a FROM line after any flags), plus
    a Helm mapping that pairs `repository:` with `tag:` (its `_helm_refs`), so a name
    in prose, a `docker run` argument or a comment is not reported. A digest
    reference whose digest is itself an `oci` digest entry is left to
    `_image_findings`, which reports it once.
    """
    if not feed.repositories:
        return []
    pattern = _repository_pattern(tuple(sorted(feed.repositories)))
    findings: list[Finding] = []
    # One pass, as in `_image_findings`: the line, its start and its comment marker are
    # carried from one match to the next, and every look back stops at _REF_WINDOW.
    line, last, line_start = 1, 0, 0
    comment_for, comment_at = -1, -1
    matched = False
    for m in pattern.finditer(text):
        matched = True
        start, end = m.span()
        newlines = text.count("\n", last, start)
        if newlines:
            line += newlines
            line_start = text.rfind("\n", last, start) + 1
        last = start
        lo = max(line_start, start - _REF_WINDOW)
        stop = max(text.rfind(c, lo, start) for c in _REF_DELIMITERS)
        if stop < 0 and lo > line_start:
            continue  # a reference longer than the window is not read
        ref_start = lo if stop < 0 else stop + 1
        image = feed.repository(text[ref_start:end])
        if image is None:
            continue  # another registry's name (`ghcr.io/tomicdd/artex`) or a template
        rest = _REF_REST_RE.match(text, end)
        rest_end = end if rest is None else rest.end()
        listed_digest = _DIGEST_RE.search(text, end, rest_end)
        if listed_digest is not None and feed.image(listed_digest.group(1)) is not None:
            continue
        if comment_for != line_start:
            line_end = text.find("\n", line_start)
            marker = _LINE_COMMENT_RE.search(text, line_start, len(text) if line_end < 0 else line_end)
            comment_for, comment_at = line_start, -1 if marker is None else marker.end()
        if 0 <= comment_at <= ref_start:
            continue
        prefix = text[lo:ref_start]
        # A FROM line is judged from its first word, which a cut prefix may not hold.
        if not (_in_image_slot(prefix) if lo == line_start else _IMAGE_KEY_RE.search(prefix)):
            continue
        shown = text[ref_start:rest_end]
        findings.append(make_finding(_RULE, rel, _repository_message(shown, image, feed), line))
    if matched and _kind(path.name) == "yaml":
        for name, tag, helm_line in _helm_refs(text, path):
            image = feed.repositories.get(canonical_repository(name) or "")
            if image is not None:
                findings.append(make_finding(_RULE, rel, _repository_message(f"{name}:{tag}", image, feed), helm_line))
    return findings


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """Report declared, resolved, installed, cached or referenced malicious
    releases, and unpinned launches of packages that have any.

    Args:
        project_root: The root directory of the project, or an unpacked image
            root filesystem.
        include_user_config: Also read this host's npx and uv caches, outside the
            project, and every client's user MCP config the surface table lists
            (`aak scan --include-user-config`). Off by default: a scan reads the
            user's home only when asked.
        surface_scope: `machine` (`aak scan --machine`) reads the user's and the
            machine-wide MCP configs and the launcher caches alone: no project
            file and no site-packages directory.

    Returns:
        A tuple of (list of findings, set of scanned file paths: relative to the
        root, absolute for a cache or a user's config outside it).
    """
    feed = load_feed()
    findings: list[Finding] = []
    scanned: set[str] = set()
    project, user, system = surfaces.scope_reach(include_user_config, surface_scope)
    for path, kind in _files(project_root) if project else ():
        rel = path.relative_to(project_root).as_posix()
        if kind == "mcp-dialect":
            dialect_found = _dialect_findings(path, rel, feed)
            if dialect_found is None:
                continue
            found = dialect_found
        elif kind == "manifest":
            found = _manifest_findings(path, rel, feed)
        elif kind == "lockfile":
            found = _lockfile_findings(path, rel, feed)
        else:
            found = _image_findings(path, rel, feed)
        scanned.add(rel)
        findings.extend(found)
    for located in surfaces.host_mcp_files(user=user, system=system) if user or system else ():
        rel = shown_path(located.path, project_root)
        if rel in scanned:
            continue  # a user file that is the project's own (the scanned root is the home)
        host_found = _dialect_findings(located.path, rel, feed)
        if host_found is not None:
            scanned.add(rel)
            findings.extend(host_found)
    reported: set[Path] = set()
    if project:
        findings.extend(_installed_findings(project_root, feed, scanned, reported))
    if user:
        findings.extend(_npx_cache_findings(feed, scanned))
        findings.extend(_uv_cache_findings(feed, scanned, reported))
    return findings, scanned


__all__ = ["dependency_kind", "scan", "exact_pin", "listed_release", "npm_cache_dir", "uv_cache_dir"]
