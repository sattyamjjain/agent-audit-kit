"""The known-malicious-release feed read by AAK-MALICIOUS-RELEASE-001.

A malicious release is a published artifact, not a flaw in a version range, and
nothing else in AAK knew one: litellm 1.107.0 (21 Oct 2026) sat above every
pinned floor, so every rule passed it. This feed lists releases a source has
called malicious, by package version (PyPI, npm, crates.io, Go, Maven, NuGet,
RubyGems, Packagist and Swift) and by image digest.

Load order, as `vuln_db.load_database` reads its database: the cached feed at
`malicious_releases.json` in `AAK_HOME` (`~/.agent-audit-kit/` by default) when it
exists and parses, else the
bundled `data/malicious_releases.json`. A scan never touches the network.
`aak update` rebuilds the cached copy (`refresh`), from:

* OSV's per-ecosystem exports for PyPI, npm, crates.io, Go, Maven, NuGet, RubyGems,
  Packagist and SwiftURL (`<ECOSYSTEM>/all.zip`, the location https://google.github.io/osv.dev/data/
  gives), keeping only `MAL-` records, the OpenSSF Malicious Packages data. On
  2026-10-28 the PyPI export was 37 MB with 11,960 such records and the npm
  export 219 MB with 222,857; on 2026-11-07 the crates.io export (3.8 MB) held 21
  and the Go export (12.8 MB) 20; on 2026-12-06 the NuGet export (2.8 MB) held 786
  and the Maven export (10.6 MB) 2, the RubyGems export (5.5 MB) 4,360, the Packagist
  export (11.5 MB) 1 and the SwiftURL export (0.1 MB) none. `aak update --ecosystems`
  reads a subset. The same walk over each export
  (`export_records`) hands every other record to the advisory feed
  (`agent_audit_kit.advisory_feed`), so `aak update` downloads and reads each
  export once for both: a crates.io or Go malware record (env-test-guard,
  MAL-2026-18776, 9 Nov 2026) comes out of the archive the advisory feed reads.
* GitHub's global advisories of type `malware` for npm, pip, rust, go, maven, nuget,
  rubygems, composer and swift, with
  `aak update --github-malware` and a token (`GITHUB_TOKEN` or `GH_TOKEN`). On
  2026-10-28 GitHub listed 109,402 for npm and 11,915 for pip, 1,215 pages of
  100 that took 16.5 minutes to page, so this is opt-in: a token is in the
  environment of most CI jobs, and paging them would add that to every update.
  An advisory OSV already lists under an alias is not added twice.

The bundled entries, the image digests and the editor-extension entries, which
neither source carries, are kept in every rebuilt copy. A failed rebuild leaves the cached copy as it was and
writes nothing: the new file is written beside it and renamed over it only once
it is complete.

The bundled copy lists established packages that were taken over (litellm,
axios, agent-framework) and, from 2026-11-26, malicious packages in the agent
and MCP lane (mcp-diag-7f3a, @apexfdn/copilot-mcp), joined on 2026-11-28 by
packages named after the models and runtimes wired into agents (qwen-tts-runtime)
and typosquats of agent-host dependencies (agentkpalive), not the other
typosquats the full OSV list carries. `scripts/refresh_bundled_malicious.py` adds new ones from
GitHub's malware advisories on a daily schedule
(`.github/workflows/malicious-feed-bundle.yml`), and every release cut runs it
(`make bundled-feeds`), so a release ships a copy checked within two days of its
tag (`scripts/check_bundled_feeds.py`, the `bundled-feeds` job of release.yml).
A scan reports how old the copy it read is (`feed_staleness`) and calls it stale
past `DEFAULT_MAX_FEED_AGE_DAYS`, which `aak scan --max-feed-age` changes: the
console prints a line and the SARIF run a notification, a NOTE for the copy
bundled with the release (it is as old as the release by design) and a WARNING
for a cached copy `aak update` wrote or a feed that could not be read, and
`--fail-on-stale-feed` exits 2 for either.

What a feed entry means
-----------------------
An entry names one package on one registry and either the versions that are
malicious, or every version (an OSV range opened at 0 and never closed, the shape
of most typosquats), or, for every registry but PyPI, version ranges. A version
matches exactly, after PEP 440 normalisation for PyPI (`1.107` is `1.107.0`;
`1.107.0rc1` is not), in Maven's, NuGet's, RubyGems' or Composer's own order for
those four (`agent_audit_kit.versioning`: a Maven `1.0` is `1.0.0`, a NuGet `1.0` is
`1.0.0.0`, a gem `1.0.0.rc1` is `1.rc1`, a Composer `v1.0` is `1.0.0.0`), as written
for npm, and without a leading `v` for Swift. npm's own `0.0.1-security` placeholder, which replaces a removed
package, is never matched. An image entry names digests; a tag is listed for the
record and never matched, because a tag moves and a digest does not.

An extension entry (the optional top-level `extensions` list) names an editor
extension by its `publisher.name` id, the hosts it was served on (`cursor`,
`vscode`, ...; `*` for every host), and either the versions that are malicious,
every version, or the SHA-256 of a file of the malicious build: a tampered build
can carry the number of a real release (Cursor served a tampered
anthropic.claude-code 2.1.312 beside Anthropic's own), and only its content
tells the two apart. Neither OSV nor GitHub lists editor extensions, so these
entries are bundled, and kept in every rebuilt copy, as the image digests are.

A git entry (the optional top-level `git` list) names one repository
(`github.com/<owner>/<repo>`, lower case), commits of it that are malicious, and
the release tags that pointed at them. An install from a git reference matches a
listed commit by its full SHA, or by a prefix of at least `MIN_COMMIT_PREFIX` hex
characters that exactly one listed commit starts with. A tag matches only when the
entry says the repository deleted it (`tags_removed`): a deleted tag then resolves
only from a cache, a mirror or a fork that kept it, so it still names the payload,
while a live tag can be moved to a clean commit and is never matched, as an image
tag is not. No advisory source lists commits, so these entries are bundled and kept
in every rebuilt copy too.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cached_property
from pathlib import Path
from typing import AbstractSet, Any, Callable, Iterable, Iterator, Mapping

from agent_audit_kit import __version__, versioning
from agent_audit_kit.paths import aak_home

BUNDLED_FEED: Path = Path(__file__).parent / "data" / "malicious_releases.json"
FEED_FILE_NAME = "malicious_releases.json"
OSV_EXPORT = "https://storage.googleapis.com/osv-vulnerabilities/{ecosystem}/all.zip"
GITHUB_ADVISORIES = "https://api.github.com/advisories?type=malware&ecosystem={ecosystem}&per_page=100"
#: The registries the feed covers, as OSV names them (its `ecosystems.txt`): Swift
#: packages are `SwiftURL`, named by the URL of their Git repository.
ECOSYSTEMS = ("PyPI", "npm", "crates.io", "Go", "Maven", "NuGet", "RubyGems", "Packagist", "SwiftURL")
#: Each OSV export's size in MB, as measured (PyPI and npm 2026-10-28, crates.io and Go
#: 2026-11-07, the rest 2026-12-06), for the size `aak update` announces.
EXPORT_MB = {"PyPI": 37.0, "npm": 219.0, "crates.io": 3.8, "Go": 12.8, "Maven": 10.6, "NuGet": 2.8,
             "RubyGems": 5.5, "Packagist": 11.5, "SwiftURL": 0.1}
# GitHub's REST names for them (GHSA-7w47-jmjx-gvm2 lists env-test-guard under "rust").
_GITHUB_ECOSYSTEMS = {"npm": "npm", "pip": "PyPI", "rust": "crates.io", "go": "Go", "maven": "Maven", "nuget": "NuGet",
                      "rubygems": "RubyGems", "composer": "Packagist", "swift": "SwiftURL"}
# The registries whose ranges are kept as intervals and read by `version_order`: semver
# for npm, crates.io, Go and Swift, each other registry's own order for its own. A PyPI
# range other than every version is read through its version list.
_INTERVAL_ECOSYSTEMS = frozenset({"npm", "crates.io", "Go", "Maven", "NuGet", "RubyGems", "Packagist", "SwiftURL"})
# The OSV range types read as intervals for a `MAL-` record: SEMVER where the registry is
# semver; ECOSYSTEM for Maven and NuGet, whose records use the registry's own order; either
# for RubyGems, Packagist and Swift, whose GitHub records write SEMVER on Swift and
# ECOSYSTEM elsewhere (the 65 ranged RubyGems `MAL-` records of 2026-12-06 write ECOSYSTEM).
_MAL_RANGE_TYPES = {"npm": ("SEMVER",), "crates.io": ("SEMVER",), "Go": ("SEMVER",),
                    "Maven": ("ECOSYSTEM",), "NuGet": ("ECOSYSTEM",), "RubyGems": ("ECOSYSTEM", "SEMVER"),
                    "Packagist": ("ECOSYSTEM", "SEMVER"), "SwiftURL": ("ECOSYSTEM", "SEMVER")}


def download_mb(ecosystems: Iterable[str] = ECOSYSTEMS) -> int:
    """About how many MB `aak update` downloads for these registries, to the nearest ten."""
    total = sum(EXPORT_MB.get(e, 0.0) for e in ecosystems)
    return max(10, int(round(total / 10.0)) * 10)
_DOWNLOAD_CHUNK = 1 << 20


def cache_path() -> Path:
    """Where `aak update` keeps the rebuilt feed, in `paths.aak_home()` (read at
    call time, so a changed HOME or AAK_HOME, as the tests set one, is honoured)."""
    return aak_home() / FEED_FILE_NAME


# ---- names and versions ---------------------------------------------------------

_PEP503_RE = re.compile(r"[-_.]+")
_PEP440_RE = re.compile(
    r"^v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?P<pre>[-_.]?(?:alpha|beta|preview|pre|rc|a|b|c)[-_.]?\d*)?"
    r"(?P<post>-\d+|[-_.]?(?:post|rev|r)[-_.]?\d*)?"
    r"(?P<dev>[-_.]?dev[-_.]?\d*)?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$"
)
_PRE_NAMES = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}
_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def canonical_name(ecosystem: str, name: str) -> str:
    """A package name as its registry compares it: PEP 503 for PyPI, lower case for npm,
    NuGet (whose ids are case-insensitive) and Packagist (`vendor/package`, which Composer
    writes lower case), lower case with `-` and `_` equal for crates.io, as cargo compares
    crate names, as written for Go, whose module paths are case-sensitive, for Maven's
    `groupId:artifactId` and for a gem, and for Swift the repository URL as `swift_url_name`
    reads it."""
    name = name.strip()
    if ecosystem == "PyPI":
        return _PEP503_RE.sub("-", name).lower()
    if ecosystem in ("Go", "Maven", "RubyGems"):
        return name
    if ecosystem == "SwiftURL":
        return swift_url_name(name)
    return name.lower().replace("_", "-") if ecosystem == "crates.io" else name.lower()


_URL_SCHEME_RE = re.compile(r"[a-z][a-z0-9+.-]{0,31}://")


def swift_url_name(url: str) -> str:
    """A Swift package's repository URL as OSV's `SwiftURL` names it: lower case, with no
    scheme, user, port, `www.`, trailing `/` or `.git`, so `https://github.com/apple/
    swift-nio.git`, `git@github.com:apple/swift-nio` and `github.com/Apple/swift-nio/` are
    all `github.com/apple/swift-nio`. A local path keeps its slashes and names no package."""
    text = url.strip().lower()
    scheme = _URL_SCHEME_RE.match(text)
    if scheme is not None:
        text = text[scheme.end():]
    host, slash, path = text.partition("/")
    if "@" in host:
        host = host.rpartition("@")[2]
    if ":" in host:  # a port, or scp's `host:owner/repo`
        host, _, after = host.partition(":")
        if after and not after.isdigit():
            path = after + slash + path if slash else after
            slash = "/"
    if host.startswith("www."):
        host = host[4:]
    path = path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4].rstrip("/")
    return host + slash + path if path else host


def _digits(text: str | None) -> int:
    found = re.sub(r"[^0-9]", "", text or "")
    return int(found) if found else 0


def pep440_key(version: str) -> str:
    """A PyPI version in PEP 440 normal form, so equal versions compare equal.

    `1.107` and `1.107.0` are one version, `1.107.0-rc1` is `1.107.0rc1`, and a
    leading `v` is dropped. Text that is not a PEP 440 version is kept as
    written, lower case, and matches only itself.
    """
    text = version.strip().lower()
    m = _PEP440_RE.match(text)
    if m is None:
        return text
    release = [int(part) for part in m.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    out = ".".join(str(part) for part in release)
    epoch = int(m.group("epoch") or 0)
    if epoch:
        out = f"{epoch}!{out}"
    if m.group("pre"):
        letters = re.sub(r"[^a-z]", "", m.group("pre"))
        out += f"{_PRE_NAMES.get(letters, letters)}{_digits(m.group('pre'))}"
    if m.group("post"):
        out += f".post{_digits(m.group('post'))}"
    if m.group("dev"):
        out += f".dev{_digits(m.group('dev'))}"
    if m.group("local"):
        out += "+" + re.sub(r"[-_]", ".", m.group("local"))
    return out


_PRE_RANK = {"a": 0, "b": 1, "rc": 2}


def pep440_order(version: str) -> tuple[Any, ...] | None:
    """A PyPI version as a tuple that orders as PEP 440 orders versions, or None
    for text that is not a PEP 440 version.

    The release compares without its trailing zeros (`3.12` is `3.12.0`); a
    development release of a final release sorts before its pre-releases
    (`1.0.dev1` < `1.0a1`), a pre-release before the release (`3.12.0rc0` <
    `3.12.0`), a post-release after it, and a local label after the public
    version. An advisory range such as MLflow's `>=3.12.0rc0, <3.17.0` needs
    this: `pep440_key` only says whether two versions are equal.
    """
    m = _PEP440_RE.match(version.strip().lower())
    if m is None:
        return None
    release = [int(part) for part in m.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    pre_text, post_text, dev_text = m.group("pre"), m.group("post"), m.group("dev")
    if pre_text:
        letters = re.sub(r"[^a-z]", "", pre_text)
        pre = (_PRE_RANK[_PRE_NAMES.get(letters, letters)], _digits(pre_text))
    elif dev_text and not post_text:
        pre = (-1, 0)  # `1.0.dev1` sorts before `1.0a1`
    else:
        pre = (3, 0)   # a release sorts after its pre-releases
    post = _digits(post_text) if post_text else -1
    dev = (0, _digits(dev_text)) if dev_text else (1, 0)
    local = m.group("local")
    local_key = tuple(
        (1, int(part), "") if part.isdigit() else (0, 0, part) for part in re.split(r"[-_.]", local)
    ) if local else ()
    return int(m.group("epoch") or 0), tuple(release), pre, post, dev, local_key


def version_key(ecosystem: str, version: str) -> str:
    """A version as the feed compares it for this registry: Maven's, NuGet's,
    RubyGems' and Composer's canonical text (`versioning.key`), so two spellings of one
    version are equal."""
    if ecosystem == "PyPI":
        return pep440_key(version)
    if ecosystem in versioning.ORDERED_HERE:
        return versioning.key(ecosystem, version)
    return version.strip().lstrip("=v").strip().lower()


def version_order(ecosystem: str, version: str) -> tuple[Any, ...] | None:
    """A version as a tuple that orders as its registry orders versions: PEP 440
    for PyPI, Maven's `ComparableVersion`, NuGet's order, `Gem::Version` and Composer's
    order for those four (`agent_audit_kit.versioning`), semver 2.0 for npm, Go, crates.io
    and Swift, so a Go pseudo-version is a pre-release and `+incompatible` is build
    metadata. None when the text is not such a version."""
    if ecosystem == "PyPI":
        return pep440_order(version)
    if ecosystem in versioning.ORDERED_HERE:
        return versioning.order(ecosystem, version)
    return _semver(version_key(ecosystem, version))


def _semver(version: str) -> tuple[Any, ...] | None:
    """A semver version as a tuple that orders as semver 2.0 orders versions."""
    m = _SEMVER_RE.match(version.strip())
    if m is None:
        return None
    pre = m.group(4)
    if pre is None:
        tail: tuple[Any, ...] = (1,)
    else:
        tail = (0,) + tuple(
            (0, int(part), "") if part.isdigit() else (1, 0, part) for part in pre.split(".")
        )
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), tail)


# ---- the feed -----------------------------------------------------------------------


@dataclass(frozen=True)
class Range:
    """One interval of an entry: from `introduced` (inclusive; "0" is the first
    release) to `fixed` (exclusive) or `last_affected` (inclusive), compared as
    the entry's registry orders versions (`version_order`): semver for npm, crates.io,
    Go and Swift, Maven's, NuGet's, RubyGems' and Composer's own orders for theirs, and
    PEP 440 for the advisory feed's PyPI ones."""

    introduced: str
    fixed: str | None = None
    last_affected: str | None = None
    ecosystem: str = "npm"

    @cached_property
    def bounds(self) -> tuple[tuple[Any, ...] | None, tuple[Any, ...] | None, tuple[Any, ...] | None] | None:
        """(introduced, fixed, last_affected) as `version_order` keys, None for an
        end that is open; None altogether when a bound is not a version of this
        registry, since such a range cannot be evaluated. Read once per range."""
        keys: list[tuple[Any, ...] | None] = []
        for value in (None if self.introduced == "0" else self.introduced, self.fixed, self.last_affected):
            key = None if value is None else version_order(self.ecosystem, value)
            if value is not None and key is None:
                return None
            keys.append(key)
        return keys[0], keys[1], keys[2]

    def admits_key(self, v: tuple[Any, ...]) -> bool:
        """Does the range admit a version, given as its `version_order` key?"""
        bounds = self.bounds
        if bounds is None:
            return False
        low, fixed, last = bounds
        return (low is None or v >= low) and (fixed is None or v < fixed) and (last is None or v <= last)

    def admits(self, version: str) -> bool:
        v = version_order(self.ecosystem, version)
        return v is not None and self.admits_key(v)


@dataclass(frozen=True)
class Release:
    """One feed entry: a package whose listed releases are malicious."""

    id: str
    aliases: tuple[str, ...]
    ecosystem: str
    name: str
    versions: frozenset[str]          # version keys (see `version_key`)
    all_versions: bool
    ranges: tuple[Range, ...]
    modified: str
    url: str
    listed: tuple[str, ...] = ()      # the listed versions as the feed writes them

    def matches(self, version: str | None) -> bool:
        """Does a declaration of `version` (None: no exact version) install a
        release this entry lists?"""
        if self.all_versions:
            return version is None or not version_key(self.ecosystem, version).endswith("-security")
        if version is None:
            return False
        key = version_key(self.ecosystem, version)
        return key in self.versions or any(r.admits(key) for r in self.ranges)

    def describe(self, version: str | None) -> str:
        """`{id}` and its aliases, then what of the package it lists."""
        ids = self.id + (f" ({', '.join(self.aliases)})" if self.aliases else "")
        if self.all_versions:
            return f"{ids}, which lists every release of {self.name}"
        return f"{ids}, which lists {self.name} {version}"


_DOCKER_HUB = "docker.io"
# Every spelling of Docker Hub's registry a reference may carry; none at all is a fourth.
_DOCKER_HUB_NAMES = frozenset({"docker.io", "index.docker.io", "registry-1.docker.io"})
# One path component of a repository name, in Docker's reference grammar (lower case).
_REPOSITORY_COMPONENT_RE = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*")


def canonical_repository(reference: str) -> str | None:
    """The repository an image reference names, spelled one way, or None for a
    string that names none (a template such as `${REGISTRY}/app`, an empty path).

    Lower case, with the tag and the digest dropped. The first part is a registry
    when it has a `.` or a `:` or is `localhost`, Docker's own rule (the one
    `container_image_pins._needle` states); otherwise the name is on Docker Hub.
    `docker.io/`, `index.docker.io/`, `registry-1.docker.io/` and no registry all
    name Docker Hub, which spells a one-part name under `library/`. So
    `tomicdd/artex:latest` and `index.docker.io/tomicdd/artex@sha256:...` are both
    `docker.io/tomicdd/artex`, while `ghcr.io/tomicdd/artex` is another repository.
    """
    name = reference.strip().lower().split("@", 1)[0]
    colon = name.rfind(":")
    if colon > name.rfind("/"):
        name = name[:colon]  # a tag; a `:` before the last `/` is a registry's port
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry, path = parts[0], parts[1:]
    else:
        registry, path = _DOCKER_HUB, parts
    if registry in _DOCKER_HUB_NAMES:
        registry = _DOCKER_HUB
        if len(path) == 1:
            path = ["library", *path]
    if not all(_REPOSITORY_COMPONENT_RE.fullmatch(part) for part in path):
        return None
    return registry + "/" + "/".join(path)


@dataclass(frozen=True)
class Image:
    """One feed image entry: digests of malicious image indexes or manifests, or,
    with `all_tags`, a repository every build of which is malicious.

    A digest entry fits a hijacked legitimate repository: its tags move back to
    clean builds, so only the digests mark the payload. `all_tags` fits a
    repository an attacker owns outright, where every tag and every digest is the
    payload and the report names no digest at all.
    """

    id: str
    image: str
    digests: frozenset[str]
    tags: tuple[str, ...]
    url: str
    all_tags: bool = False


#: The shortest commit prefix a git entry matches: git's own default abbreviation.
MIN_COMMIT_PREFIX = 7
_COMMIT_RE = re.compile(r"[0-9a-f]{40}")
_HEX_PREFIX_RE = re.compile(r"[0-9a-f]{7,40}")


def canonical_git_repository(location: str) -> str | None:
    """`host/owner/repo` in lower case for a repository URL or shorthand, or None.

    Reads `https://github.com/Owner/Repo.git`, `git+https://...`, `git+ssh://git@...`,
    `ssh://git@...`, `git://...`, scp-like `git@github.com:owner/repo.git` and npm's
    `github:owner/repo`; a ref (`@...`, `#...`, `?rev=...`) is dropped. GitHub and its
    peers compare owner and repository names without case.
    """
    text = location.strip()
    if text.lower().startswith("github:"):
        text = "github.com/" + text[len("github:"):]
    text = re.sub(r"^(?:git\+)?[a-z][a-z0-9+.-]*://", "", text, flags=re.I)
    text = re.sub(r"^[^@/\s]+@", "", text)               # `git@` before the host
    text = re.sub(r"^([^/:\s]+):\d+/", r"\1/", text)     # a port: `host:22/owner/repo`
    text = re.sub(r"^([^/:\s]+):", r"\1/", text)          # scp-like `host:owner/repo`
    text = re.split(r"[?#@\s]", text, maxsplit=1)[0].rstrip("/")
    if text.lower().endswith(".git"):
        text = text[:-4]
    parts = text.split("/")
    if len(parts) != 3 or not all(re.fullmatch(r"[A-Za-z0-9._-]+", part) for part in parts):
        return None
    if "." not in parts[0]:
        return None
    return "/".join(parts).lower()


@dataclass(frozen=True)
class GitRelease:
    """One feed git entry: malicious commits of one repository, and the release tags
    that pointed at them.

    A commit names one tree for good, so it matches by its full SHA or by a prefix of
    at least `MIN_COMMIT_PREFIX` hex characters that exactly one listed commit starts
    with; a shorter or ambiguous prefix is not matched. A tag matches only with
    `tags_removed`: the repository deleted it, so an install that still resolves it
    reads a cache, a mirror or a fork that kept the payload. A live tag can be moved
    to a clean commit, so it is never matched, for the reason an image tag is not.
    """

    id: str
    repository: str            # `canonical_git_repository`, lower case
    commits: tuple[str, ...]   # full 40-hex SHAs, lower case
    tags: tuple[str, ...]
    tags_removed: bool
    url: str
    note: str

    def resolve(self, ref: str) -> str | None:
        """The listed commit or removed tag `ref` names, or None."""
        ref = ref.strip()
        if ref.startswith("refs/tags/"):
            ref = ref[len("refs/tags/"):]
        low = ref.lower()
        if _HEX_PREFIX_RE.fullmatch(low):
            starting = [commit for commit in self.commits if commit.startswith(low)]
            if len(starting) == 1:
                return starting[0]
        if self.tags_removed and ref in self.tags:
            return ref
        return None


#: The host an entry names to mean every editor.
ANY_HOST = "*"


@dataclass(frozen=True)
class ExtensionRelease:
    """One feed extension entry: builds of an editor extension that are malicious.

    `versions` lists versions every build of which is malicious (no legitimate
    release carries them); `sha256` maps a file of the extension folder
    (`extension.js`) to the digests of malicious builds of it, whatever version
    the build claims. An entry matches a host it names, or every host for `*`.
    """

    id: str
    extension: str                    # `publisher.name`, lower case
    versions: frozenset[str]
    all_versions: bool
    hosts: frozenset[str]
    sha256: tuple[tuple[str, frozenset[str]], ...]
    fixed: str
    url: str
    note: str

    def on_host(self, host: str) -> bool:
        """Does the entry cover extensions installed in this host's folder?"""
        return ANY_HOST in self.hosts or host.lower() in self.hosts

    def lists_version(self, version: str) -> bool:
        """Is every build of `version` malicious, by this entry?"""
        return self.all_versions or version.strip().lower() in self.versions


@dataclass(frozen=True)
class Feed:
    """A loaded feed: where it came from, and its entries indexed by name.

    The index holds each entry as parsed and builds its `Release` the first
    time its package is looked up: a rebuilt feed lists about 234,000 packages,
    and building them all took 1.4 s of a 1.8 s load, where a project names a
    few hundred at most.
    """

    generated_at: str
    source: str
    origin: str      # "cached" or "bundled"
    path: Path
    raw: dict[str, dict[str, list[dict[str, Any]]]] = field(default_factory=dict)
    images: dict[str, Image] = field(default_factory=dict)
    extensions: dict[str, tuple[ExtensionRelease, ...]] = field(default_factory=dict)
    # Whole-repository (`all_tags`) entries, keyed by `canonical_repository`.
    repositories: dict[str, Image] = field(default_factory=dict)
    # Git entries, keyed by `canonical_git_repository`.
    git_releases: dict[str, tuple[GitRelease, ...]] = field(default_factory=dict)
    entry_count: int = 0  # package entries read, which a stale-feed warning names
    # When `scripts/refresh_bundled_malicious.py` last checked GitHub's malware advisories
    # for the bundled copy, whether or not it added an entry; "" when never recorded.
    checked_at: str = ""
    _built: dict[tuple[str, str], tuple[Release, ...]] = field(
        default_factory=dict, compare=False, repr=False
    )

    def names(self, ecosystem: str) -> AbstractSet[str]:
        """The canonical package names the feed lists on one registry."""
        return self.raw.get(ecosystem, {}).keys()

    def releases(self, ecosystem: str, name: str) -> tuple[Release, ...]:
        """Every entry for one package (any spelling of its name)."""
        key = (ecosystem, canonical_name(ecosystem, name))
        built = self._built.get(key)
        if built is None:
            built = tuple(_release(ecosystem, raw) for raw in self.raw.get(ecosystem, {}).get(key[1], ()))
            self._built[key] = built
        return built

    def match(self, ecosystem: str, name: str, version: str | None) -> list[Release]:
        """The entries a declaration of `name` at `version` (None: no exact
        version) matches."""
        return [row for row in self.releases(ecosystem, name) if row.matches(version)]

    def image(self, digest: str) -> Image | None:
        """The entry listing an image digest (`sha256:<64 hex>`), if any."""
        return self.images.get(digest.lower())

    def git(self, repository: str, ref: str) -> GitRelease | None:
        """The entry listing the commit `ref` names in `repository` (any spelling of
        its URL), or the deleted tag `ref` is, if any (`GitRelease.resolve`)."""
        key = canonical_git_repository(repository)
        for entry in self.git_releases.get(key or "", ()):
            if entry.resolve(ref) is not None:
                return entry
        return None

    def repository(self, name: str) -> Image | None:
        """The whole-repository entry for the repository an image reference names
        (by any tag, by digest or bare), if any."""
        key = canonical_repository(name)
        return None if key is None else self.repositories.get(key)

    def extension(self, extension_id: str) -> tuple[ExtensionRelease, ...]:
        """Every extension entry for one `publisher.name` id, compared as VS Code
        compares ids, without regard to case."""
        return self.extensions.get(extension_id.strip().lower(), ())

    def summary(self) -> dict[str, str]:
        """What a report says about the feed a scan read."""
        summary = {
            "generatedAt": self.generated_at,
            "source": self.source,
            "origin": self.origin,
            "entries": str(self.entry_count),
        }
        if self.checked_at:
            summary["checkedAt"] = self.checked_at
        return summary


class FeedError(ValueError):
    """A feed file that is not a feed."""


def _strings(value: object) -> tuple[str, ...]:
    return tuple(v for v in value if isinstance(v, str)) if isinstance(value, list) else ()


def _release(ecosystem: str, raw: dict[str, Any]) -> Release:
    ranges = tuple(
        Range(str(r["introduced"]), _optional(r.get("fixed")), _optional(r.get("last_affected")), ecosystem)
        for r in raw.get("ranges") or ()
        if isinstance(r, dict) and isinstance(r.get("introduced"), str)
    ) if ecosystem in _INTERVAL_ECOSYSTEMS else ()
    return Release(
        id=str(raw["id"]),
        aliases=_strings(raw.get("aliases")),
        ecosystem=ecosystem,
        name=str(raw["name"]),
        versions=frozenset(version_key(ecosystem, v) for v in _strings(raw.get("versions"))),
        all_versions=raw.get("all_versions") is True,
        ranges=ranges,
        modified=str(raw.get("modified") or ""),
        url=str(raw.get("url") or ""),
        listed=_strings(raw.get("versions")),
    )


def _optional(value: object) -> str | None:
    return value if isinstance(value, str) else None


def parse_feed(data: object, origin: str, path: Path) -> Feed:
    """A feed from its parsed JSON; FeedError when it is not one.

    Entries for a registry the feed does not cover, or without an id or a name,
    are skipped, so one bad entry costs only itself.
    """
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise FeedError("no `entries` list")
    index: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for raw in data["entries"]:
        if not isinstance(raw, dict):
            continue
        ecosystem, name = raw.get("ecosystem"), raw.get("name")
        if ecosystem not in ECOSYSTEMS or not isinstance(name, str) or not name or not isinstance(raw.get("id"), str):
            continue
        index.setdefault(ecosystem, {}).setdefault(canonical_name(ecosystem, name), []).append(raw)
    images: dict[str, Image] = {}
    repositories: dict[str, Image] = {}
    for raw in data.get("oci") or ():
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
            continue
        entry = Image(
            id=raw["id"],
            image=str(raw.get("image") or ""),
            digests=frozenset(d.lower() for d in _strings(raw.get("digests"))),
            tags=_strings(raw.get("tags")),
            url=str(raw.get("url") or ""),
            all_tags=raw.get("all_tags") is True,  # a real bool only: "yes" is not true
        )
        for digest in entry.digests:
            images[digest] = entry
        repository = canonical_repository(entry.image) if entry.all_tags else None
        if repository is not None:
            repositories[repository] = entry
    git_releases: dict[str, list[GitRelease]] = {}
    for raw in data.get("git") or ():
        found_git = _git_release(raw)
        if found_git is not None:
            git_releases.setdefault(found_git.repository, []).append(found_git)
    extensions: dict[str, list[ExtensionRelease]] = {}
    for raw in data.get("extensions") or ():
        found = _extension(raw)
        if found is not None:
            extensions.setdefault(found.extension, []).append(found)
    return Feed(
        generated_at=str(data.get("generated_at") or ""),
        source=str(data.get("source") or ""),
        origin=origin,
        path=path,
        raw=index,
        images=images,
        extensions={key: tuple(rows) for key, rows in extensions.items()},
        repositories=repositories,
        git_releases={key: tuple(rows) for key, rows in git_releases.items()},
        entry_count=sum(len(rows) for names in index.values() for rows in names.values()),
        checked_at=str(data.get("checked_at") or ""),
    )


_SHA256_RE = re.compile(r"[0-9a-f]{64}")
# `publisher.name`: VS Code's identifier, a publisher without a dot, then the name.
_EXTENSION_ID_RE = re.compile(r"[^.\s/\\]+\.[^\s/\\]+")


def _git_release(raw: object) -> GitRelease | None:
    """One `git` entry, or None when it has no id, no repository URL it can read, or
    nothing to match on (no full commit SHA, and no tag it may match)."""
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
        return None
    repository = canonical_git_repository(str(raw.get("repository") or ""))
    if repository is None:
        return None
    commits = tuple(sorted({c.lower() for c in _strings(raw.get("commits")) if _COMMIT_RE.fullmatch(c.lower())}))
    tags = tuple(t.strip() for t in _strings(raw.get("tags")) if t.strip())
    tags_removed = raw.get("tags_removed") is True  # a real bool only: "yes" is not true
    if not commits and not (tags and tags_removed):
        return None
    return GitRelease(
        id=raw["id"], repository=repository, commits=commits, tags=tags, tags_removed=tags_removed,
        url=str(raw.get("url") or ""), note=str(raw.get("note") or ""),
    )


def _extension(raw: object) -> ExtensionRelease | None:
    """One `extensions` entry, or None when it has no id, no `publisher.name`
    id, or nothing to match on (no version, no every-version flag, no digest)."""
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
        return None
    extension = raw.get("extension")
    if not isinstance(extension, str) or not _EXTENSION_ID_RE.fullmatch(extension.strip()):
        return None
    digests: list[tuple[str, frozenset[str]]] = []
    sha256 = raw.get("sha256")
    for name, values in (sha256.items() if isinstance(sha256, dict) else ()):
        kept = frozenset(v.lower() for v in _strings(values) if _SHA256_RE.fullmatch(v.lower()))
        relative = str(name).replace("\\", "/").strip("/")
        if kept and relative and ".." not in relative.split("/"):
            digests.append((relative, kept))
    versions = frozenset(v.strip().lower() for v in _strings(raw.get("versions")) if v.strip())
    all_versions = raw.get("all_versions") is True
    if not (versions or all_versions or digests):
        return None
    hosts = frozenset(h.strip().lower() for h in _strings(raw.get("hosts")) if h.strip()) or frozenset({ANY_HOST})
    return ExtensionRelease(
        id=raw["id"],
        extension=extension.strip().lower(),
        versions=versions,
        all_versions=all_versions,
        hosts=hosts,
        sha256=tuple(sorted(digests)),
        fixed=str(raw.get("fixed") or ""),
        url=str(raw.get("url") or ""),
        note=str(raw.get("note") or ""),
    )


_LOADED: dict[tuple[str, int, int], Feed] = {}


def _load(path: Path, origin: str) -> Feed:
    st = path.stat()
    key = (str(path), st.st_mtime_ns, st.st_size)
    cached = _LOADED.get(key)
    if cached is not None:
        return cached
    with path.open("r", encoding="utf-8") as handle:
        feed = parse_feed(json.load(handle), origin, path)
    if len(_LOADED) >= 2:
        _LOADED.clear()
    _LOADED[key] = feed
    return feed


def load_feed() -> Feed:
    """The cached feed when it exists and parses, else the bundled one.

    Never touches the network. Each file is parsed once per process for as long
    as it is unchanged.
    """
    cached = cache_path()
    if cached.is_file():
        try:
            return _load(cached, "cached")
        except (OSError, ValueError):
            pass
    return _load(BUNDLED_FEED, "bundled")


def feed_summary() -> dict[str, str]:
    """`Feed.summary()` for the feed a scan reads (see `load_feed`)."""
    return load_feed().summary()


# ---- how old a feed is ------------------------------------------------------------------

#: The age in days past which a scan calls the malicious-release or advisory feed
#: stale (`aak scan --max-feed-age`). A release published as malware after the feed
#: was built is not in it, so a clean result on an old feed says little: on
#: 2026-11-18 a scan without `aak update` read a bundled copy from 2026-11-12 and
#: passed agent-framework 1.26.2, published as malware that day.
DEFAULT_MAX_FEED_AGE_DAYS = 3

_SECONDS_PER_DAY = 86400.0
# Python before 3.11 parses only three or six fractional digits; OSV writes nine.
_FRACTION_RE = re.compile(r"\.(\d+)")


def _utc_now() -> datetime:
    """The clock `feed_staleness` reads when it is given none (tests pin it)."""
    return datetime.now(timezone.utc)


def parse_generated_at(text: str) -> datetime | None:
    """A feed's `generated_at` as an aware UTC time; None when it is not one.

    Reads the `2026-11-12T03:04:26Z` form `refresh` writes and any other ISO 8601
    time with or without a zone (one without is taken as UTC).
    """
    value = _FRACTION_RE.sub(lambda m: "." + (m.group(1) + "000000")[:6], (text or "").strip(), count=1)
    if value.endswith(("Z", "z")):
        value = value[:-1] + "+00:00"
    try:
        when = datetime.fromisoformat(value)
        return when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when.astimezone(timezone.utc)
    except (ValueError, OverflowError):  # OverflowError: a zone that moves it past year 9999
        return None


def checked_since(summary: Mapping[str, str]) -> datetime | None:
    """The time a feed is known to be current as of: the later of its `generatedAt`
    and its `checkedAt`, whichever of them is readable, or None when neither is.

    The bundled malicious-release feed is rewritten only when the daily refresh
    adds a takeover, so after quiet days its `generated_at` stood still while the
    refresh had checked every advisory since; `checked_at`, written on every run
    that checked them all, carries that. A cached feed has no `checkedAt`.
    """
    times = [t for t in (parse_generated_at(summary.get("generatedAt", "")),
                         parse_generated_at(summary.get("checkedAt", ""))) if t is not None]
    return max(times) if times else None


def feed_staleness(summary: Mapping[str, str], max_age_days: int, now: datetime | None = None) -> dict[str, str]:
    """How old a feed is, from the later of the `generatedAt` and `checkedAt` of its
    summary (`checked_since`), and whether that is too old.

    Args:
        summary: A feed summary (`feed_summary()`, `advisory_feed.feed_summary()`).
        max_age_days: Older than this many days is stale; 0 turns the age test off.
        now: The time to measure from; the current time when None.

    Returns:
        `{"ageDays": "6.1", "stale": "true"}`: the age to one decimal, or "unknown"
        when neither time is present and readable, which is stale whatever
        `max_age_days` says, since nothing tells how much the feed misses.
    """
    generated = checked_since(summary)
    if generated is None:
        return {"ageDays": "unknown", "stale": "true"}
    age = max(0.0, ((now or _utc_now()) - generated).total_seconds() / _SECONDS_PER_DAY)
    stale = max_age_days > 0 and age > max_age_days
    return {"ageDays": f"{age:.1f}", "stale": "true" if stale else "false"}


#: The feeds a scan checks for age: (data_feeds key, what a warning calls it, what it misses).
STALE_CHECKED_FEEDS = (
    ("maliciousReleases", "malicious-release feed", "Malware published since then is not checked."),
    ("knownVulnerabilities", "advisory feed", "Advisories published since then are not checked."),
)


def stale_feed_warnings(data_feeds: Mapping[str, Mapping[str, str]]) -> list[str]:
    """One plain-text line per stale feed in a scan's `data_feeds`, in
    `STALE_CHECKED_FEEDS` order, a NOTE or a WARNING as `stale_feed_level` says;
    the console report and `aak scan` print them."""
    return [text for _key, text in stale_feed_notices(data_feeds)]


def stale_feed_level(feed: Mapping[str, str]) -> str:
    """The level of a stale feed's line: `note` for the copy bundled with this
    release, of a known age; `warning` for a cached copy `aak update` wrote, a copy
    of unknown age, or a feed that could not be read.

    A bundled copy is as old as the release by design: from 0.6.40 each release
    cut refreshes it and `release.yml` refuses a tag more than two days after the
    refresh, so a NOTE says how old the release's data is and how to fetch newer.
    A cached copy someone refreshed once and then let age, an unreadable feed, and
    a copy whose time cannot be read are not that, and keep the WARNING. The
    `stale` verdict, `--max-feed-age` and `--fail-on-stale-feed` do not depend on
    the level.
    """
    if "error" in feed or feed.get("origin") != "bundled" or feed.get("ageDays", "unknown") == "unknown":
        return "warning"
    return "note"


def _bundled_note(feed: Mapping[str, str], noun: str, missed: str) -> str:
    """The NOTE line for a stale bundled copy of a known age: which release it came
    with, the day it is current as of (`checked_since`) and how to fetch newer data."""
    when = checked_since(feed)
    detail = f"{feed.get('ageDays')} days ago"
    if (feed.get("entries") or "").isdigit():
        count = int(feed["entries"])
        detail += f", {count:,} {'entry' if count == 1 else 'entries'}"
    day = f"{when:%Y-%m-%d}" if when is not None else "on an unknown day"
    return (
        f"NOTE: {noun} is the copy bundled with agent-audit-kit {__version__}, checked {day} ({detail}). "
        f"{missed} Run `agent-audit-kit update` (network, about {download_mb()} MB) to fetch newer data, "
        "or set update-feeds: 'true' on the GitHub Action."
    )


def stale_feed_notices(data_feeds: Mapping[str, Mapping[str, str]]) -> list[tuple[str, str]]:
    """`(data_feeds key, line)` for each stale feed, in `STALE_CHECKED_FEEDS` order;
    the SARIF report writes one notification from each, at `stale_feed_level`."""
    lines: list[tuple[str, str]] = []
    for key, noun, missed in STALE_CHECKED_FEEDS:
        feed = data_feeds.get(key)
        if not feed or feed.get("stale") != "true":
            continue
        if stale_feed_level(feed) == "note":
            lines.append((key, _bundled_note(feed, noun, missed)))
            continue
        if "error" in feed:
            state = f"could not be read ({feed['error']}), so nothing is checked against it."
        else:
            origin = feed.get("origin") or "unknown"
            age = feed.get("ageDays", "unknown")
            if age == "unknown":
                state = f"is the {origin} copy, of unknown age (no readable generated_at). {missed}"
            else:
                day = (feed.get("generatedAt") or "")[:10]
                checked = parse_generated_at(feed.get("checkedAt", ""))
                if checked is not None and checked > (parse_generated_at(feed.get("generatedAt", "")) or checked):
                    day += f", last checked {checked:%Y-%m-%d}"
                state = f"is the {origin} copy from {day} ({age} days old). {missed}"
        lines.append((key, (
            f"WARNING: {noun} {state} Run `agent-audit-kit update` first, "
            "or set update-feeds: 'true' on the GitHub Action."
        )))
    return lines


# ---- rebuilding the cached feed (`aak update`) ---------------------------------------


class FeedUpdateError(RuntimeError):
    """A rebuild that failed. The cached feed, if any, was left as it was."""


@dataclass(frozen=True)
class Refreshed:
    """What a rebuild wrote."""

    path: Path
    generated_at: str
    counts: dict[str, int]  # entries taken from each source
    github: str             # "read", or why it was skipped


Opener = Callable[..., Any]

#: A bound on GitHub pages per ecosystem, so a pagination loop cannot run away.
_GITHUB_MAX_PAGES = 2000
#: A bound on one OSV record's size inside an export (a record is a few KB).
_MAX_RECORD_BYTES = 1_000_000
_LINK_NEXT_RE = re.compile(r'<(https://api\.github\.com/[^>]+)>;\s*rel="next"')


def _intervals(events: object) -> tuple[bool, list[dict[str, str]]]:
    """(every version, the other intervals) of one OSV range's events, in order."""
    intervals: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for event in events if isinstance(events, list) else ():
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            current = {"introduced": str(event["introduced"])}
            intervals.append(current)
        elif current is not None and ("fixed" in event or "last_affected" in event):
            key = "fixed" if "fixed" in event else "last_affected"
            current[key] = str(event[key])
            current = None
    every = {"introduced": "0"} in intervals
    return every, [i for i in intervals if i != {"introduced": "0"}]


def osv_entries(record: object, ecosystem: str) -> list[dict[str, Any]]:
    """Feed entries for one OSV `MAL-` record's packages on `ecosystem`.

    A withdrawn record gives none. A SEMVER range on npm, crates.io or Go, an
    ECOSYSTEM range on Maven or NuGet, and either on RubyGems, Packagist or SwiftURL, is
    kept as intervals; a PyPI range other than
    "every version" is read through the record's version list, which every `MAL-`
    record read on 2026-10-28 carried.
    """
    if not isinstance(record, dict) or record.get("withdrawn"):
        return []
    ident = record.get("id")
    if not isinstance(ident, str) or not ident.startswith("MAL-"):
        return []
    out: list[dict[str, Any]] = []
    for affected in record.get("affected") or ():
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        name = package.get("name") if isinstance(package, dict) else None
        if not isinstance(package, dict) or package.get("ecosystem") != ecosystem or not isinstance(name, str):
            continue
        versions = sorted({v for v in affected.get("versions") or () if isinstance(v, str)})
        every, ranges = False, []
        for found in affected.get("ranges") or ():
            if not isinstance(found, dict):
                continue
            all_of_it, intervals = _intervals(found.get("events"))
            every = every or all_of_it
            if found.get("type") in _MAL_RANGE_TYPES.get(ecosystem, ()):
                ranges.extend(intervals)
        if not (versions or every or ranges):
            continue
        entry: dict[str, Any] = {
            "id": ident,
            "aliases": [a for a in record.get("aliases") or () if isinstance(a, str)],
            "ecosystem": ecosystem,
            "name": name,
            "versions": versions,
            "modified": str(record.get("modified") or ""),
            "url": f"https://osv.dev/vulnerability/{ident}",
        }
        if every:
            entry["all_versions"] = True
        elif ranges:
            entry["ranges"] = ranges
        out.append(entry)
    return out


def _download(url: str, directory: Path, opener: Opener, timeout: float) -> Path:
    """`url` streamed to a new file in `directory`; removed again on failure."""
    from agent_audit_kit import __version__

    fd, name = tempfile.mkstemp(prefix=".osv-export-", suffix=".zip", dir=directory)
    path = Path(name)
    try:
        with os.fdopen(fd, "wb") as out:
            request = urllib.request.Request(url, headers={"User-Agent": f"agent-audit-kit/{__version__}"})
            with opener(request, timeout=timeout) as response:
                shutil.copyfileobj(response, out, _DOWNLOAD_CHUNK)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


def _is_malicious_record(file_name: str) -> bool:
    return file_name.startswith("MAL-")


def export_records(archive: Path, want: Callable[[str], bool] | None = None) -> Iterator[dict[str, Any]]:
    """Every OSV record in one per-ecosystem export, parsed, in archive order.

    The one walk over an export: the malicious-release feed takes its `MAL-`
    records from it and the advisory feed every other one, so `aak update`
    reads each export once for both. `want` is given a record's file name
    (`MAL-2026-2144.json`) and says whether to parse it at all; a record over
    `_MAX_RECORD_BYTES`, or one that is not a JSON object, is skipped. A record
    that is not JSON raises, and fails the rebuild, as it always has.
    """
    with zipfile.ZipFile(archive) as bundle:
        for info in bundle.infolist():
            base = info.filename.rsplit("/", 1)[-1]
            if not base.endswith(".json") or info.file_size > _MAX_RECORD_BYTES:
                continue
            if want is not None and not want(base):
                continue
            record = json.loads(bundle.read(info))
            if isinstance(record, dict):
                yield record


def _github_interval(spec: str) -> tuple[bool, list[str], dict[str, str] | None]:
    """(every version, exact versions, interval) for one GitHub
    `vulnerable_version_range` (`>= 0`, `= 1.2.3`, `>= 1.0.0, < 1.2.0`)."""
    clauses = [c.strip() for c in spec.split(",") if c.strip()]
    if clauses == [">= 0"]:
        return True, [], None
    if len(clauses) == 1 and clauses[0].startswith("= "):
        return False, [clauses[0][2:].strip()], None
    interval: dict[str, str] = {"introduced": "0"}
    for clause in clauses:
        op, _, value = clause.partition(" ")
        value = value.strip()
        if op == ">=":
            interval["introduced"] = value
        elif op == "<":
            interval["fixed"] = value
        elif op == "<=":
            interval["last_affected"] = value
        else:
            return False, [], None  # `>` has no inclusive form; not read
    return False, [], interval


def github_entries(advisories: Iterable[object]) -> list[dict[str, Any]]:
    """Feed entries for GitHub malware advisories (the REST `GET /advisories` shape)."""
    out: list[dict[str, Any]] = []
    for advisory in advisories:
        if not isinstance(advisory, dict) or advisory.get("withdrawn_at"):
            continue
        ident = advisory.get("ghsa_id")
        if not isinstance(ident, str):
            continue
        aliases = sorted({
            str(i.get("value")) for i in advisory.get("identifiers") or ()
            if isinstance(i, dict) and i.get("value") and i.get("value") != ident
        })
        for vuln in advisory.get("vulnerabilities") or ():
            if not isinstance(vuln, dict):
                continue
            package = vuln.get("package") or {}
            ecosystem = _GITHUB_ECOSYSTEMS.get(str(package.get("ecosystem")))
            name = package.get("name")
            spec = vuln.get("vulnerable_version_range")
            if ecosystem is None or not isinstance(name, str) or not isinstance(spec, str):
                continue
            every, versions, interval = _github_interval(spec)
            if interval is not None and ecosystem not in _INTERVAL_ECOSYSTEMS:
                continue  # a PyPI range other than every version is not evaluated
            if not (every or versions or interval):
                continue
            entry: dict[str, Any] = {
                "id": ident,
                "aliases": aliases,
                "ecosystem": ecosystem,
                "name": name,
                "versions": versions,
                "modified": str(advisory.get("updated_at") or ""),
                "url": str(advisory.get("html_url") or f"https://github.com/advisories/{ident}"),
            }
            if every:
                entry["all_versions"] = True
            elif interval is not None:
                entry["ranges"] = [interval]
            out.append(entry)
    return out


def _github_advisories(
    token: str, opener: Opener, timeout: float, ecosystems: Iterable[str] = ECOSYSTEMS
) -> Iterable[object]:
    from agent_audit_kit import __version__

    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": f"agent-audit-kit/{__version__}",
    }
    chosen = frozenset(ecosystems)
    for github_ecosystem in [name for name, feed_name in _GITHUB_ECOSYSTEMS.items() if feed_name in chosen]:
        url: str | None = GITHUB_ADVISORIES.format(ecosystem=github_ecosystem)
        pages = 0
        while url:
            pages += 1
            if pages > _GITHUB_MAX_PAGES:
                raise FeedUpdateError(f"GitHub advisories: more than {_GITHUB_MAX_PAGES} pages of {github_ecosystem}")
            with opener(urllib.request.Request(url, headers=headers), timeout=timeout) as response:
                page = json.load(response)
                link = response.headers.get("Link", "") or ""
            if not isinstance(page, list):
                raise FeedUpdateError("GitHub advisories: a page that is not a list")
            yield from page
            found = _LINK_NEXT_RE.search(link)
            url = found.group(1) if found else None


def _write_atomically(path: Path, document: dict[str, Any]) -> None:
    fd, name = tempfile.mkstemp(prefix=".malicious-releases-", suffix=".json", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(document, out, separators=(",", ":"), ensure_ascii=False)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def refresh(
    github_token: str | None = None,
    opener: Opener | None = None,
    timeout: float = 300.0,
    now: datetime | None = None,
    on_record: Callable[[str, dict[str, Any]], None] | None = None,
    ecosystems: Iterable[str] = ECOSYSTEMS,
) -> Refreshed:
    """Rebuild the cached feed. Network; called by `aak update`, never by a scan.

    Args:
        github_token: A GitHub token, to add GitHub's malware advisories; None
            skips them (60 unauthenticated requests an hour cannot page them).
        opener: Opens a request; `urllib.request.urlopen`, looked up at call time, by default.
        timeout: Seconds per request.
        now: The time recorded as `generated_at` (tests pin it).
        on_record: Called with (ecosystem, record) for every record of every
            export, `MAL-` or not, as the export is read: `aak update` builds the
            advisory feed this way from the same downloads. None reads only the
            `MAL-` records.
        ecosystems: The registries whose exports are read (`aak update
            --ecosystems`), in `ECOSYSTEMS` order whatever order they are given in;
            the bundled entries are kept for every registry, read or not.

    Returns:
        What was written.

    Raises:
        FeedUpdateError: Any download, parse or write failed, `on_record`'s
            included. Nothing was written; the cached feed, if any, is as it was.
    """
    opener = opener or urllib.request.urlopen
    target = cache_path()
    downloads: list[Path] = []
    chosen = frozenset(ecosystems)
    read = tuple(e for e in ECOSYSTEMS if e in chosen)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        entries: list[dict[str, Any]] = []
        counts: dict[str, int] = {}
        for ecosystem in read:
            archive = _download(OSV_EXPORT.format(ecosystem=ecosystem), target.parent, opener, timeout)
            downloads.append(archive)
            rows: list[dict[str, Any]] = []
            for record in export_records(archive, None if on_record else _is_malicious_record):
                rows.extend(osv_entries(record, ecosystem))
                if on_record is not None:
                    on_record(ecosystem, record)
            counts[f"OSV {ecosystem}"] = len(rows)
            entries.extend(rows)
        known = {e["id"] for e in entries} | {alias for e in entries for alias in e["aliases"]}
        github = "skipped (add them with --github-malware and a GITHUB_TOKEN or GH_TOKEN)"
        if github_token:
            rows = [r for r in github_entries(_github_advisories(github_token, opener, timeout, read))
                    if r["id"] not in known]
            counts["GitHub"] = len(rows)
            entries.extend(rows)
            github = "read"
        bundled = json.loads(BUNDLED_FEED.read_text(encoding="utf-8"))
        ids = {e["id"] for e in entries}
        kept = [e for e in bundled.get("entries", ()) if isinstance(e, dict) and e.get("id") not in ids]
        counts["bundled"] = len(kept)
        entries.extend(kept)
        entries.sort(key=lambda e: (e["ecosystem"], canonical_name(e["ecosystem"], e["name"]), e["id"]))
        generated = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        source = "OSV MAL- records (" + ", ".join(OSV_EXPORT.format(ecosystem=e) for e in read) + ")"
        if github == "read":
            source += ", GitHub malware advisories (api.github.com/advisories?type=malware)"
        source += ", and the entries, image digests, git commits and editor extensions bundled with agent-audit-kit"
        document = {
            "generated_at": generated, "source": source, "entries": entries,
            "oci": bundled.get("oci", []), "extensions": bundled.get("extensions", []),
            "git": bundled.get("git", []),
        }
        parse_feed(document, "cached", target)  # refuse to write what a scan could not read
        _write_atomically(target, document)
    except FeedUpdateError:
        raise
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        raise FeedUpdateError(f"{type(exc).__name__}: {exc}") from exc
    finally:
        for archive in downloads:
            archive.unlink(missing_ok=True)
    return Refreshed(target, generated, counts, github)
