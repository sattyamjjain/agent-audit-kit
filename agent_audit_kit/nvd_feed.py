"""NVD's records of CNA version data, for the advisory feed AAK-KNOWN-VULN-001 reads.

On 0.6.29 a project that locked langflow 1.12.8 passed every rule. IBM's
Langflow OSS bulletin of 28 Oct 2026 names 1.0.0 through 1.12.8 (CVE-2026-110186,
CVSS 9.8), but OSV had no record for it, and the advisory feed read only OSV.
The one machine-readable range was the CNA's own, in NVD's record of the CVE.
This module reads those records into the same feed, for the CVEs OSV has no
package record of.

What NVD carries
----------------
NVD's CVE API 2.0 returns, beside the CPE `configurations` NVD adds once it has
analysed a record, the CNA's affected data:
`vulnerabilities[].cve.affected[].affectedData[]`, each with `vendor`, `product`,
an optional `packageURL`, `repo` and `defaultStatus`, and `versions[]` of
`version`, `lessThan` or `lessThanOrEqual`, `versionType` and `status`. That is
the shape of the four records saved under tests/fixtures/nvd_cna on 2026-10-30.
A block whose `source` is the record's CNA (`sourceIdentifier`) is read; one
added by another source (an ADP) only when no block names the CNA. A record with
no affected data, CPE `configurations` only, is not read here and is counted.

Which package a record names
----------------------------
In this order, never from a name alone:

1. the CNA's `packageURL` when it is `pkg:pypi/<name>`, `pkg:npm/<name>`
   (`pkg:npm/%40scope/name` is `@scope/name`), `pkg:golang/<module path>` (every
   segment, in the case the record writes it: Go module paths are case-sensitive),
   `pkg:cargo/<name>` (one segment: crates have no scope), `pkg:maven/<group>/<artifact>`
   (Maven's `group:artifact`), `pkg:nuget/<id>`, `pkg:gem/<name>`,
   `pkg:composer/<vendor>/<name>` (Packagist's `vendor/name`) or
   `pkg:swift/<host>/<owner>/<name>` (the repository OSV's `SwiftURL` names). A
   packageURL of another registry (`pkg:hex/...`) names a package AAK does not read, and
   the entry is dropped;
2. else its `collectionURL` when that is PyPI, npm, Maven Central, NuGet, RubyGems or
   Packagist (`collection_package`): a package's own page
   (`https://pypi.org/project/<name>/`, `https://www.npmjs.com/package/<name>`,
   `https://www.nuget.org/packages/<id>`, `https://rubygems.org/gems/<name>`,
   `https://packagist.org/packages/<vendor>/<name>`), or the registry itself, as the
   CVE JSON 5 schema's examples write it (`https://pypi.python.org`,
   `https://registry.npmjs.org`, `https://repo.maven.apache.org/maven2`,
   `https://api.nuget.org/v3/index.json`, `https://rubygems.org`,
   `https://packagist.org`), with the name in `packageName` (`group:artifact` for
   Maven, `vendor/name` for Packagist). A page and a
   `packageName` that disagree name nothing: the entry is not guessed at, and
   counts as unmapped. JFrog's record of CVE-2026-120338 (prefab-ui, CVSS 10.0)
   names its package this way and no other, and was dropped before;
3. else a row of the reviewed map, `data/cna_package_map.json`, whose `repo` is
   the CNA's `repo`, or whose `vendor` and `product` are the CNA's (compared
   without case or surrounding space). A row is added only after checking that
   the package's own page on pypi.org or npmjs.com names the same project. Every
   matching row maps: agentfront/enclave's sandbox is npm `@enclave-vm/core`, and
   was `enclave-vm` through 2.7.0, so its records get both;
4. else, only during `aak update` and only for a record of GitHub's CNA
   (security-advisories@github.com), which writes a repository's owner as
   `vendor` and its name as `product` and often no package until GitHub reviews
   the advisory, the registries' own word (`RegistryLookup`): npm's
   `registry.npmjs.org/<product>`, PyPI's `pypi.org/pypi/<product>/json`, and the
   packages npm's search (`/-/v1/search?text=<product>&size=250`) links to the
   repository `github.com/<vendor>/<product>`. A package is accepted only when its
   own metadata names that repository (npm's `repository`; PyPI's `project_urls`
   and `home_page`, compared as `_repo_key` writes them) and it has published a
   release, with files on PyPI, inside the record's range. Exactly one accepted
   package, with no search hit left unread, maps (how = "registry-repo"), and only
   when it names the repository's root. Several map nothing and are printed for a
   reviewed row: npm holds copies of `@circleci/mcp-server-circleci` and
   `auth-fetch-mcp` republished under other scopes with the original's repository
   field, and a name never picks one. So is one that names a folder of the
   repository (npm's `repository.directory`, a `/tree/<ref>/<path>` link): it is
   one part of a repository that may publish several, and on 11 Dec 2026 the one
   package for misskey-dev/misskey's record about its server was `misskey-js`,
   the SDK in its `packages/misskey-js`. The exception is a monorepo's package
   named as the record's product and kept in a folder of that name: when exactly
   one accepted package's name and folder's last segment both equal the product,
   compared case-folded, no accepted package sits at the root and none was left
   unread, it maps (how = "registry-repo-folder"), whatever other folders were
   accepted. vitejs/vite's CVE-2026-140097 (CISA KEV, 11 Dec 2026) names product
   `vite`; npm's `vite` names `packages/vite` of the repository, and npm's
   `create-vite` (`packages/create-vite`) is accepted beside it, so `vite` maps
   and `create-vite` does not; `misskey-js` is not named `misskey` and is still
   printed. A repository whose candidates name no repository at all is counted
   unverifiable.

   The step asks nothing about a record whose CVE OSV already lists (`known`).
   On 11 Dec 2026 NVD held 10,347 records of GitHub's modified in 120 days;
   10,271 mapped to nothing and named 2,942 repositories, and leaving out the
   CVEs that OSV's npm and PyPI records of that day list left 1,948. Its
   bounds: one request a second (`REGISTRY_INTERVAL`); at most
   `REGISTRY_LOOKUPS` (100) repositories an update (`--registry-lookups`), those
   of the most severe and newest records first, the rest left for the next
   update; at most `REGISTRY_MAX_CANDIDATES` (5) search hits read a repository,
   the rest listed unread; answers over `REGISTRY_MAX_BYTES` (10,000,000) not
   read, except an npm package document, whose releases are then read from npm's
   abbreviated document and its repository from `/<name>/latest`, each under the
   same cap (npm's `vite` was 39,064,262 bytes in full on 12 Dec 2026, 2,378,132
   abbreviated); each answer cached under `paths.aak_home()` for `REGISTRY_CACHE_DAYS`
   (30), in a file read only up to `REGISTRY_CACHE_MAX_BYTES` (20,000,000). A
   failed read costs only its repository, which the next update asks again.

An entry that maps to none of these, and to no launch row (below), is dropped, and the
record counted unmapped; `Tally.unmapped_pairs` counts the (vendor, product)
pairs such records name, which `aak update` prints so the map grows from them,
and `Tally.github_unmapped_pairs` those of GitHub's records whose CVE OSV does not
list, printed on their own line: the first line is mostly operating systems.

What a project launches
-----------------------
A record can name software that is on neither registry: MoLing, a Go MCP server
shipped as a binary (CVE-2026-62863, CVSS 9.6), or TAKO, an agent app shipped as
the image `fctrid/ai-agent-for-okta` (CVE-2026-63377, 9.8), both of 30 Oct 2026
and both left unmapped. A launch row of the same map (`launch`) names the ways a
project starts such software, as the project's own repository shows them: the
`commands` an MCP config runs, the Go `go_modules` it starts with `go run`, and
the `images` a compose file or `docker run` names. It maps a record as a package
row does, by `repo`, else by vendor and product, and never by a name alone. Such
an entry goes to a third list of the feed, `launch`, in the package entries'
shape plus `repo` and `match` (`commands`, `go_modules`, `images`); its versions
are read on semver 2.0 with a leading `v` dropped (`LAUNCH`): a Go module
version is semver, a Go pseudo-version a semver pre-release, and GitHub writes
their ranges in it. AAK-KNOWN-VULN-002 matches it against what a project launches.

Which versions
--------------
`status: affected` entries, read on the registry's own order (`malicious_feed.
version_order`: PEP 440 for PyPI, semver for npm, Go, crates.io and Swift, Maven's,
NuGet's, RubyGems' and Composer's own orders),
whatever `versionType` says of `semver`, `custom`, `python`, `maven` or `nuget`;
another type (a git commit) is not read:

* `version` with `lessThan` is `[version, lessThan)`, with `lessThanOrEqual`
  `[version, lessThanOrEqual]`; a `version` of "0" or "*" starts at the first
  release, and an end of "*" is open. `changes` split the range where the
  status moves.
* `version` alone is one listed release when it is one. Otherwise it is read as
  GitHub's advisory grammar, the only way GitHub's CNA writes a range: one or
  more of `< x`, `<= x`, `> x`, `>= x` and `= x`, comma-separated, each x a
  version of the registry (`"< 0.5.0"`, `">= 2.2.0, < 3.0.1"`). Of the 5,650
  records GitHub's CNA published in the 120 days to 2026-10-31, none carried a
  `lessThan`, 4,270 versions read `< x` and 3,621 `>= x, < x`. One lower and one
  upper bound at most, or `= x` alone. `> x` starts at the first version after
  x, which semver has (3.0.1-0 after 3.0.0) and PEP 440, Maven, NuGet, RubyGems and
  Composer do not, so on those five it is not read (5 of the 8,210 versions used it).
  Other text (`"1.0 to 1.8.0"`,
  `">= 12.0.0 < 15.5.21"` with no comma) is not read.
* `defaultStatus: affected` makes every release affected but the ones the
  entries exclude. That is read when each exclusion is a range ending before a
  version (`lessThan`) or open-ended, since a feed interval starts inclusively;
  an excluded single release, an inclusive end or `changes` leave the record
  unread rather than reported wider than the CNA wrote it. One shape is read
  otherwise, since 2026-12-23: a block that excludes nothing and lists no single
  release, and whose every affected range ends at a version, is affected in those
  ranges alone. Read strictly, the default would still cover every release after
  them, and a range repeating the default would say nothing; VulnCheck writes its
  records this way, and read strictly AAK reported every release of repomix
  (CVE-2026-59702, below 1.14.1), the current 1.19.0 at CRITICAL, and of
  @zereight/mcp-gitlab and openclaw. A range ending at "*", or no range at all,
  still leaves every release affected.

Severity is the record's CVSS 3.x score computed from its vector
(`advisory_feed.cvss3_base_score`, NVD's own Primary metric before a CNA's),
else the 4.0 metric's `baseSeverity` label, else MEDIUM; `scored_by` says which
(`nvd-cvss3`, `nvd-label`, or ""), and a label-scored entry keeps the label as
`rated`, since the feed puts NONE and LOW at MEDIUM. A record CISA lists as known exploited carries
NVD's copy of the listing, `cisaExploitAdd` and `cisaActionDue`, and its entries
keep them as `kev_added` and `kev_due` (`nvd_kev`): NVD's CVE-2026-140097, Vite's,
carried 2026-12-11 and 2026-12-14 on 2026-12-12. A scan reads them as KEV dates
where the catalog beside the feed does not list the CVE. A package entry also keeps, as
`advisories`, the GitHub security advisories the record cites by URL (`cited_advisories`):
a CNA other than GitHub's, VulnCheck's among them, files a CVE for an advisory a project
published on its own repository without the repository's advisory naming the CVE, and the
advisory feed reads that repository's advisory from NVD's record, not twice.

What `aak update` reads
-----------------------
Every record modified in the last N days (`--nvd-days`, 120 by default, the
API's longest window), 2,000 a page, with `NVD_API_KEY` when it is set, pausing
between requests as NVD asks (six seconds without a key) and backing off on a
rate-limit or server error. On 2026-10-30 a 120-day window held 100,047 records:
51 pages of about 4 MB that NVD served at about 20 s each. A failure costs this
half only: `aak update` keeps the NVD entries it cached before and rebuilds the
OSV half. A scan never touches the network.

NVD changes records while they are paged. Its API sorts a query's records by
`published`, oldest first, "regardless of the parameters selected", and leaves out
a record "modified more recently than the specified period". Its change history
shows 258 changes to 253 records from 18:17 to 18:35Z on 21 Dec 2026, about 13 a
minute and four between two pages, and 201 of the 229 records whose last change
fell then were published that month, at the end of the order. Paged upward by
`startIndex`, a record that leaves moves every later record down an index, and the
one moved onto an index already read is never read; a record changed before its
page is read is in no page at all. That day each of two refreshes of the bundled
feed missed one record of its lane so: CVE-2026-150240, unchanged since 17 Dec,
and CVE-2026-156181, which CISA's ADP changed at 18:20:11, after the window's end
and before the last pages were read. So `iter_pages` reads the first page, then the
rest from the top index down, where a record that leaves moves only records already
read, and the first page again once the total has moved. `fetch` then reads the
records changed from the window's end to that moment (`_top_up`), again while one
such read spans more than one page, at most `TOP_UPS` times, each starting where the
one before ended, and the window's `end` becomes where the last ended: every record
NVD last changed before it is read, and one it changes later is the next update's. A
record read twice is converted and counted once, from the copy with the later
`lastModified` (`_Copies`). A read costs one page more once the total has moved, plus
the top-ups' pages, usually one each.
"""

from __future__ import annotations

import http.client
import json
import math
import os
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Collection, Iterable, Iterator, Literal, NamedTuple

from agent_audit_kit.advisory_feed import ADVISORY_ECOSYSTEMS, LAUNCH, _dicts, _interval, bucket, cvss3_base_score
from agent_audit_kit.malicious_feed import (
    _SEMVER_RE,
    Range,
    canonical_name,
    version_key,
    version_order,
)
from agent_audit_kit.paths import aak_home

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PACKAGE_MAP: Path = Path(__file__).parent / "data" / "cna_package_map.json"
#: The longest lastModified window NVD's API accepts, and `aak update`'s default.
MAX_WINDOW_DAYS = 120
DEFAULT_DAYS = 120
#: The largest page NVD serves.
PAGE_SIZE = 2000
#: Seconds between requests: NVD asks for six without an API key; a key allows 50 in 30 s.
REQUEST_INTERVAL = 6.0
REQUEST_INTERVAL_WITH_KEY = 0.6
#: Attempts per page, and the first back-off in seconds (doubled each time).
ATTEMPTS = 5
BACKOFF = 6.0
#: A bound on pages, so a query that never ends cannot run on: 500 x 2,000 records.
MAX_PAGES = 500
#: Top-up queries after the window's own, each from where the one before ended: the
#: next runs only when one spans more than one page (`_top_up`).
TOP_UPS = 3
TIMEOUT = 180.0
#: 524 is the proxy in front of NVD giving up on a slow answer; the next try usually gets one.
_RETRY_STATUSES = frozenset({403, 429, 500, 502, 503, 504, 524})
_PURL_REGISTRIES = {"pypi": "PyPI", "npm": "npm", "golang": "Go", "cargo": "crates.io", "maven": "Maven",
                    "nuget": "NuGet", "gem": "RubyGems", "composer": "Packagist", "swift": "SwiftURL"}
# What a Go module path is made of (golang.org/x/mod/module), so a stray space is no module.
_GO_MODULE_RE = re.compile(r"[A-Za-z0-9._~+-]+(?:/[A-Za-z0-9._~+-]+)*")
_READ_VERSION_TYPES = frozenset({"", "semver", "custom", "python", "maven", "nuget"})
_LABELS = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "MEDIUM", "NONE": "MEDIUM"}
_START = "0"
#: (vendor, product) pairs that say nothing, left out of `Tally.unmapped_pairs`.
_NAMELESS = frozenset({"", "n/a", "na", "unknown", "-"})

Opener = Callable[..., Any]


class NvdUpdateError(RuntimeError):
    """An NVD read that failed; what was cached before is kept."""


def _default_opener() -> Opener:
    """`urllib.request.urlopen`, looked up at call time (the tests replace it)."""
    return urllib.request.urlopen


def _default_sleep(seconds: float) -> None:
    time.sleep(seconds)


# ---- the reviewed map ------------------------------------------------------------------------


@dataclass(frozen=True)
class MapRow:
    """One reviewed mapping from a CNA's naming to a package."""

    vendor: str
    product: str
    repo: str        # normalised (`_repo_key`); "" when the row names none
    ecosystem: str   # "PyPI" or "npm"
    name: str
    reviewed: str


def _fold(value: object) -> str:
    return " ".join(value.split()).casefold() if isinstance(value, str) else ""


def _repo_key(value: object) -> str:
    """A repository URL as rows and records compare it: `github.com/owner/repo`,
    without scheme, `www.`, `.git` or a trailing slash, lower case."""
    if not isinstance(value, str) or not value.strip():
        return ""
    text = value.strip().lower()
    for prefix in ("git+", "https://", "http://", "git://", "ssh://", "git@"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    text = text.replace(":", "/", 1) if text.startswith("github.com:") else text
    text = text.removeprefix("www.").split("#", 1)[0].split("?", 1)[0].rstrip("/")
    return text[:-4] if text.endswith(".git") else text


def load_package_map(path: Path = PACKAGE_MAP) -> tuple[MapRow, ...]:
    """The reviewed rows. A row without a vendor and product, a registry the feed
    reads, a name or a review date is skipped, so one bad row costs only itself."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    rows: list[MapRow] = []
    for raw in _dicts(data.get("rows") if isinstance(data, dict) else None):
        values = {key: raw.get(key) for key in ("vendor", "product", "ecosystem", "name", "reviewed")}
        if not all(isinstance(v, str) and v.strip() for v in values.values()):
            continue
        if values["ecosystem"] not in ADVISORY_ECOSYSTEMS:
            continue
        rows.append(MapRow(
            vendor=str(values["vendor"]).strip(),
            product=str(values["product"]).strip(),
            repo=_repo_key(raw.get("repo")),
            ecosystem=str(values["ecosystem"]),
            name=str(values["name"]).strip(),
            reviewed=str(values["reviewed"]).strip(),
        ))
    return tuple(rows)


@dataclass(frozen=True)
class LaunchRow:
    """One reviewed launch row: what a project runs to start a piece of software
    that is on neither registry."""

    vendor: str
    product: str
    repo: str                    # normalised (`_repo_key`); "" when the row names none
    commands: tuple[str, ...]    # file names an MCP config's `command` runs, lower case
    go_modules: tuple[str, ...]  # Go module paths, lower case
    images: tuple[str, ...]      # image names as the project's docs write them, lower case
    reviewed: str


def _names(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(dict.fromkeys(v.strip().lower() for v in value if isinstance(v, str) and v.strip()))


def load_launch_map(path: Path = PACKAGE_MAP) -> tuple[LaunchRow, ...]:
    """The reviewed launch rows. A row without a vendor, a product and a review
    date, or naming nothing to match, is skipped, so one bad row costs only itself."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    rows: list[LaunchRow] = []
    for raw in _dicts(data.get("launch") if isinstance(data, dict) else None):
        values = {key: raw.get(key) for key in ("vendor", "product", "reviewed")}
        if not all(isinstance(v, str) and v.strip() for v in values.values()):
            continue
        row = LaunchRow(
            vendor=str(values["vendor"]).strip(),
            product=str(values["product"]).strip(),
            repo=_repo_key(raw.get("repo")),
            commands=_names(raw.get("commands")),
            go_modules=_names(raw.get("go_modules")),
            images=_names(raw.get("images")),
            reviewed=str(values["reviewed"]).strip(),
        )
        if row.repo or row.commands or row.go_modules or row.images:
            rows.append(row)
    return tuple(rows)


def map_launch(affected: dict[str, Any], rows: Iterable[LaunchRow]) -> LaunchRow | None:
    """The launch row one CNA affected entry names, by its `repo`, else by its
    vendor and product, as `map_package` reads a package row; None for none."""
    rows = tuple(rows)
    repo = _repo_key(affected.get("repo"))
    if repo:
        for row in rows:
            if row.repo and row.repo == repo:
                return row
    vendor, product = _fold(affected.get("vendor")), _fold(affected.get("product"))
    if vendor and product:
        for row in rows:
            if _fold(row.vendor) == vendor and _fold(row.product) == product:
                return row
    return None


def purl_package(purl: object) -> tuple[str, str] | None:
    """(registry, name) for a `pkg:pypi/...`, `pkg:npm/...`, `pkg:golang/...`,
    `pkg:cargo/...`, `pkg:maven/...`, `pkg:nuget/...`, `pkg:gem/...`, `pkg:composer/...`
    or `pkg:swift/...` packageURL, else None.

    The version, qualifiers and subpath are dropped and each segment is
    percent-decoded, so `pkg:npm/%40scope/name@2.11.0` is npm `@scope/name`.
    A Go name is the whole module path, every segment joined with `/`; a Maven name is
    its namespace and name as `group:artifact` (`pkg:maven/org.apache.logging.log4j/
    log4j-core` is `org.apache.logging.log4j:log4j-core`), and a Maven packageURL
    without both is not read; a Packagist name is its vendor and name
    (`pkg:composer/neuron-core/neuron-ai`), and a Swift name the host, owner and
    repository the purl specification makes it (`pkg:swift/github.com/apple/swift-nio`),
    neither read without all its parts. Anything else, a PyPI, crates.io, NuGet or gem
    name with a namespace or an npm name of more than scope and name, is not read. The
    name comes back as the record writes it; `malicious_feed.canonical_name` folds it
    for comparison, and leaves a Go path, a Maven coordinate or a gem alone.
    """
    if not isinstance(purl, str) or not purl.strip().lower().startswith("pkg:"):
        return None
    rest = purl.strip()[4:].lstrip("/").split("#", 1)[0].split("?", 1)[0]
    kind, _, path = rest.partition("/")
    registry = _PURL_REGISTRIES.get(kind.strip().lower())
    if registry is None:
        return None
    name = "/".join(urllib.parse.unquote(segment) for segment in path.split("/") if segment).strip()
    head, _, _ = name.rpartition("@")
    if head:  # `name@version`; a scoped name's own `@` is its first character
        name = head
    parts = name.split("/")
    if registry == "Go":
        return (registry, name) if _GO_MODULE_RE.fullmatch(name) else None
    if registry == "Maven":
        coordinate = ":".join(parts)
        return (registry, coordinate) if len(parts) == 2 and _registry_name(registry, coordinate) else None
    if registry == "Packagist":
        return (registry, name) if len(parts) == 2 and _registry_name(registry, name) else None
    if registry == "SwiftURL":
        return (registry, name) if len(parts) >= 3 and _GO_MODULE_RE.fullmatch(name) else None
    if registry == "npm" and name.startswith("@"):
        scoped = len(parts) == 2 and len(parts[0]) > 1 and bool(parts[1])
        return (registry, name) if scoped else None
    return (registry, name) if name and len(parts) == 1 and "@" not in name else None


# A PyPI or npm `collectionURL`: the registry's own host, then a package page's path.
_PYPI_PAGE_HOSTS = frozenset({"pypi.org"})
_PYPI_ROOT_HOSTS = frozenset({"pypi.org", "pypi.python.org"})
_NPM_PAGE_HOSTS = frozenset({"www.npmjs.com", "npmjs.com"})
_NPM_ROOT_HOSTS = frozenset({"www.npmjs.com", "npmjs.com", "registry.npmjs.org"})
_PYPI_NAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_NPM_PART_RE = re.compile(r"[a-z0-9~-][a-z0-9._~-]*")
# Maven Central's and NuGet's registries, by host: the repository root a CVE record's
# `collectionURL` names (with the coordinate in `packageName`), and NuGet's package pages.
_MAVEN_ROOTS = frozenset({("repo.maven.apache.org", ("maven2",)), ("repo1.maven.org", ("maven2",)),
                          ("central.sonatype.com", ())})
_NUGET_ROOTS = frozenset({("api.nuget.org", ("v3", "index.json")), ("www.nuget.org", ()), ("nuget.org", ())})
_NUGET_PAGE_HOSTS = frozenset({"www.nuget.org", "nuget.org"})
# RubyGems' and Packagist's registries, by host: the root a `collectionURL` names (with
# the name in `packageName`), and their package pages (`/gems/<name>`, `/packages/<v>/<n>`).
_RUBYGEMS_HOSTS = frozenset({"rubygems.org", "www.rubygems.org"})
_PACKAGIST_HOSTS = frozenset({"packagist.org", "www.packagist.org", "repo.packagist.org"})
# A Maven `groupId:artifactId`, a NuGet package id, a gem name and a Packagist
# `vendor/name`, as their registries allow them.
_MAVEN_COORDINATE_RE = re.compile(r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+")
_NUGET_ID_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")
_GEM_NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,199}")
_PACKAGIST_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,199}/[A-Za-z0-9][A-Za-z0-9_.-]{0,199}")


def _registry_name(registry: str, name: str) -> bool:
    """Is `name` a name this registry can carry (a PyPI project, an npm package or
    `@scope/package`, a Maven `group:artifact`, a NuGet id, a gem, a Packagist
    `vendor/name`)? Nothing is looked up."""
    if registry == "PyPI":
        return bool(_PYPI_NAME_RE.fullmatch(name))
    if registry == "Maven":
        return bool(_MAVEN_COORDINATE_RE.fullmatch(name))
    if registry == "NuGet":
        return bool(_NUGET_ID_RE.fullmatch(name))
    if registry == "RubyGems":
        return bool(_GEM_NAME_RE.fullmatch(name))
    if registry == "Packagist":
        return bool(_PACKAGIST_NAME_RE.fullmatch(name))
    parts = name[1:].split("/") if name.startswith("@") else [name]
    expected = 2 if name.startswith("@") else 1
    return len(parts) == expected and all(_NPM_PART_RE.fullmatch(part) for part in parts)


def collection_package(collection_url: object, package_name: object) -> tuple[str, str] | Literal[False] | None:
    """(registry, name) a CNA's `collectionURL` and `packageName` name together.

    The CVE JSON 5 schema defines `collectionURL` as the URL "identifying a
    package collection (determines the meaning of packageName)", and its examples
    give the registries by their root (`https://pypi.python.org`,
    `https://registry.npmjs.org`); CNAs also write a package's own page
    (`https://pypi.org/project/prefab-ui/`). Read here, exactly:

    * a PyPI project page, `https://pypi.org/project/<name>` with or without the
      trailing slash, or an npm package page, `https://www.npmjs.com/package/<name>`
      or `.../package/@scope/<name>`: the name is the page's, and a `packageName`,
      when present, must be the same package (PEP 503 for PyPI, exact for npm);
    * the registry's root (`https://pypi.org`, `https://pypi.python.org`,
      `https://www.npmjs.com`, `https://registry.npmjs.org`): the name is
      `packageName`, which must then be present;
    * Maven Central's repository root (`https://repo.maven.apache.org/maven2`,
      `https://repo1.maven.org/maven2`, `https://central.sonatype.com`) with a
      `packageName` of `group:artifact`, and NuGet's (`https://api.nuget.org/v3/index.json`,
      `https://www.nuget.org`) with the package id, or a NuGet package page,
      `https://www.nuget.org/packages/<id>`, whose id a `packageName` must match
      without regard to case, as NuGet compares ids;
    * RubyGems' root (`https://rubygems.org`) with the gem in `packageName`, or a gem's
      page, `https://rubygems.org/gems/<name>`, whose name a `packageName` must match
      exactly; Packagist's root (`https://packagist.org`, `https://repo.packagist.org`)
      with `vendor/name` in `packageName`, or a package's page,
      `https://packagist.org/packages/<vendor>/<name>`, matched without regard to case.

    Returns:
        (registry, name); None when the URL is not one of these (a GitHub URL, a
        vendor's site, another registry), so the reviewed map is asked as before;
        False when it is one but names no package this way (a page and a
        `packageName` that disagree, a root without one, a name the registry
        cannot carry), which is not guessed at.
    """
    if not isinstance(collection_url, str) or not collection_url.strip():
        return None
    try:
        parts = urllib.parse.urlsplit(collection_url.strip())
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if (parts.scheme.lower() not in ("http", "https") or port is not None or parts.username or parts.password
            or parts.query or parts.fragment):
        return None
    segments = [urllib.parse.unquote(segment) for segment in parts.path.split("/")]
    if segments and segments[-1] == "":
        segments.pop()  # one trailing slash
    segments = segments[1:] if segments and segments[0] == "" else segments
    given = package_name.strip() if isinstance(package_name, str) and package_name.strip() else None
    registry: str | None = None
    named: str | None = None
    if (host, tuple(segments)) in _MAVEN_ROOTS:
        registry = "Maven"
    elif (host, tuple(segments)) in _NUGET_ROOTS:
        registry = "NuGet"
    elif host in _NUGET_PAGE_HOSTS and len(segments) == 2 and segments[0] == "packages":
        registry, named = "NuGet", segments[1]
    elif host in _RUBYGEMS_HOSTS and (not segments or (len(segments) == 2 and segments[0] == "gems")):
        registry, named = "RubyGems", (segments[1] if segments else None)
    elif host in _PACKAGIST_HOSTS and (not segments or (len(segments) == 3 and segments[0] == "packages")):
        registry, named = "Packagist", ("/".join(segments[1:]) if segments else None)
    elif not segments and (host in _PYPI_ROOT_HOSTS or host in _NPM_ROOT_HOSTS):
        registry = "PyPI" if host in _PYPI_ROOT_HOSTS else "npm"
    elif host in _PYPI_PAGE_HOSTS and len(segments) == 2 and segments[0] == "project":
        registry, named = "PyPI", segments[1]
    elif host in _NPM_PAGE_HOSTS and segments[:1] == ["package"] and len(segments) in (2, 3):
        registry, named = "npm", "/".join(segments[1:])
        if len(segments) == 3 and not named.startswith("@"):
            return False
    else:
        return None
    if named is not None and given is not None:
        same = (canonical_name(registry, named) == canonical_name(registry, given)) \
            if registry in ("PyPI", "NuGet", "Packagist") else named == given
        if not same:
            return False
    name = given or named
    if not name or not _registry_name(registry, name):
        return False
    return registry, name


def map_packages(affected: dict[str, Any], rows: Iterable[MapRow]) -> list[tuple[str, str, str]]:
    """(registry, name, how it was mapped) for each package one CNA affected entry
    names; empty for none.

    Its packageURL decides when it has one; a packageURL of a registry the feed
    does not read is not overridden by the map. Else its collectionURL when that
    is a registry `collection_package` reads, and one that disagrees with its
    packageName maps nothing. Else every reviewed row matching its `repo`, else
    every row matching its vendor and product: a repository can publish one project
    under two names (agentfront/enclave's sandbox is npm `@enclave-vm/core`, and was
    `enclave-vm` through 2.7.0), and each name gets its row.
    """
    purl = affected.get("packageURL")
    if isinstance(purl, str) and purl.strip():
        found = purl_package(purl)
        return [(found[0], found[1], "packageURL")] if found else []
    collected = collection_package(affected.get("collectionURL"), affected.get("packageName"))
    if collected is False:
        return []
    if collected is not None:
        return [(collected[0], collected[1], "collectionURL")]
    rows = tuple(rows)
    repo = _repo_key(affected.get("repo"))
    if repo:
        by_repo = [(row.ecosystem, row.name, "map") for row in rows if row.repo and row.repo == repo]
        if by_repo:
            return by_repo
    vendor, product = _fold(affected.get("vendor")), _fold(affected.get("product"))
    if vendor and product:
        return [(row.ecosystem, row.name, "map") for row in rows
                if _fold(row.vendor) == vendor and _fold(row.product) == product]
    return []


def map_package(affected: dict[str, Any], rows: Iterable[MapRow]) -> tuple[str, str, str] | None:
    """The first package `map_packages` names for one CNA affected entry, or None."""
    found = map_packages(affected, rows)
    return found[0] if found else None


# ---- versions ----------------------------------------------------------------------------------


def _key(ecosystem: str, version: str) -> tuple[Any, ...]:
    """A bound's place in the registry's order; the first release sorts lowest."""
    return () if version == _START else (version_order(ecosystem, version) or ())


def _start(value: object, ecosystem: str) -> str | None:
    """A range's first release: "0" from the first release, else a version of the
    registry; None when it is neither."""
    text = str(value).strip() if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""
    if text in ("0", "*"):
        return _START
    return text if text and version_order(ecosystem, text) is not None else None


def _status(entry: dict[str, Any]) -> str:
    value = entry.get("status")
    return value.strip().lower() if isinstance(value, str) else ""


def _end(entry: dict[str, Any], ecosystem: str) -> tuple[str, str] | None:
    """("fixed" | "last" | "open", the bound) of a range entry; None when unreadable."""
    for key, kind in (("lessThan", "fixed"), ("lessThanOrEqual", "last")):
        if key in entry:
            value = entry.get(key)
            text = str(value).strip() if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""
            if text in ("*", ""):
                return ("open", "") if text == "*" else None
            return (kind, text) if version_order(ecosystem, text) is not None else None
    return None


#: One clause of GitHub's advisory grammar: an operator, then a version.
_CLAUSE_RE = re.compile(r"\s*(<=|>=|<|>|=)\s*(\S+)\s*")


def _after(version: str, ecosystem: str) -> str | None:
    """The first version after `version`, where `> version` starts.

    Semver 2.0 has one: a release's pre-releases sort below it and a longer
    pre-release above its prefix, so 3.0.1-0 follows 3.0.0, and
    4.0.0-canary.0.0 follows 4.0.0-canary.0. PEP 440 has none: below any local
    version of 1.0 sorts another (1.0+0a below 1.0+a, 1.0+00a below 1.0+0a), so
    on PyPI this is None and `> x` is not read. Neither has Maven (1.2.3.1 and
    1.2.3-sp sort between 1.2.3 and anything semver would name), NuGet (1.2.3.1),
    RubyGems (1.2.3.0.1) nor Composer (1.2.3-patch sorts above 1.2.3, and 1.2.3-patch0
    above that).
    """
    if ecosystem in ("PyPI", "Maven", "NuGet", "RubyGems", "Packagist"):
        return None
    m = _SEMVER_RE.match(version_key(ecosystem, version))
    if m is None:
        return None
    major, minor, patch, pre = m.group(1), m.group(2), m.group(3), m.group(4)
    return f"{major}.{minor}.{patch}-{pre}.0" if pre else f"{major}.{minor}.{int(patch) + 1}-0"


def comparator_ranges(text: object, ecosystem: str) -> tuple[list[Range], list[str]] | None:
    """(intervals, listed releases) for a version written in GitHub's advisory
    grammar (see the module's "Which versions"), read on `ecosystem`'s order; None
    for text that is not that grammar, or names no release.

    `< 0.5.0` is [first release, 0.5.0), `>= 2.2.0, < 3.0.1` is [2.2.0, 3.0.1),
    `<= 1.2` includes 1.2, `>= 1.0.0` has no end and `= 1.4.2` is one release.
    """
    if not isinstance(text, str) or not text.strip():
        return None
    lower: tuple[str, str] | None = None
    upper: tuple[str, str] | None = None
    exact: str | None = None
    for clause in text.split(","):
        m = _CLAUSE_RE.fullmatch(clause)
        if m is None or version_order(ecosystem, m.group(2)) is None:
            return None
        op, version = m.group(1), m.group(2)
        if op == "=":
            if exact is not None:
                return None
            exact = version
        elif op in (">", ">="):
            if lower is not None:
                return None
            lower = (op, version)
        elif upper is not None:
            return None
        else:
            upper = (op, version)
    if exact is not None:
        return ([], [exact]) if lower is None and upper is None else None
    introduced: str | None = _START
    if lower is not None:
        introduced = lower[1] if lower[0] == ">=" else _after(lower[1], ecosystem)
    if introduced is None:
        return None
    fixed = upper[1] if upper is not None and upper[0] == "<" else None
    last = upper[1] if upper is not None and upper[0] == "<=" else None
    row = Range(introduced, fixed, last, ecosystem)
    bounds = row.bounds
    if bounds is None:
        return None
    low, end, last_key = bounds
    if low is not None and ((end is not None and low >= end) or (last_key is not None and low > last_key)):
        return None  # `>= 2.0, < 1.0` admits nothing
    return [row], []


def _affected_segments(entry: dict[str, Any], ecosystem: str) -> list[Range] | None:
    """The affected intervals of one range entry, its `changes` applied; None when
    a bound or a change cannot be placed in the registry's order."""
    start = _start(entry.get("version"), ecosystem)
    end = _end(entry, ecosystem)
    if start is None or end is None:
        return None
    kind, bound = end
    points: list[tuple[str, str]] = [(start, _status(entry))]
    for change in _dicts(entry.get("changes")):
        at = change.get("at")
        if not isinstance(at, str) or version_order(ecosystem, at.strip()) is None:
            return None
        at = at.strip()
        if _key(ecosystem, at) < _key(ecosystem, start):
            continue  # before the range begins
        if kind != "open":
            beyond = _key(ecosystem, at) > _key(ecosystem, bound) if kind == "last" else (
                _key(ecosystem, at) >= _key(ecosystem, bound))
            if beyond:
                continue
        points.append((at, _status(change)))
    points.sort(key=lambda point: _key(ecosystem, point[0]))
    out: list[Range] = []
    for index, (at, status) in enumerate(points):
        if status != "affected":
            continue
        if index + 1 < len(points):
            out.append(Range(at, points[index + 1][0], None, ecosystem))
        elif kind == "open":
            out.append(Range(at, None, None, ecosystem))
        elif kind == "fixed":
            out.append(Range(at, bound, None, ecosystem))
        else:
            out.append(Range(at, None, bound, ecosystem))
    return out


def _excluded(entry: dict[str, Any], ecosystem: str) -> tuple[str, str] | None:
    """(start, end) of a release range a `defaultStatus: affected` block excludes,
    end "" when open; None when a feed interval cannot express what is left."""
    if "lessThan" not in entry and "lessThanOrEqual" not in entry:
        return None  # one excluded release: a hole an interval cannot express
    if entry.get("changes"):
        return None
    start = _start(entry.get("version"), ecosystem)
    end = _end(entry, ecosystem)
    if start is None or end is None or end[0] == "last":
        return None  # an inclusive end leaves an exclusive start, which no interval has
    return start, end[1]


def _gaps(excluded: list[tuple[str, str]], ecosystem: str) -> list[Range]:
    """Every release outside the excluded ranges, as intervals."""
    out: list[Range] = []
    cursor: str | None = _START
    for start, end in sorted(excluded, key=lambda span: _key(ecosystem, span[0])):
        if cursor is None:
            break
        if _key(ecosystem, start) > _key(ecosystem, cursor):
            out.append(Range(cursor, start, None, ecosystem))
        if end == "":
            cursor = None
        elif _key(ecosystem, end) > _key(ecosystem, cursor):
            cursor = end
    if cursor is not None:
        out.append(Range(cursor, None, None, ecosystem))
    return out


def cna_ranges(affected: dict[str, Any], ecosystem: str) -> tuple[list[Range], list[str]] | None:
    """(intervals, listed releases) one CNA affected entry declares affected, read on
    `ecosystem`'s order; None when its `defaultStatus: affected` exceptions cannot be
    expressed. An affected entry that cannot be read is skipped, which can only
    under-report."""
    default = str(affected.get("defaultStatus") or "unknown").strip().lower()
    ranges: list[Range] = []
    listed: list[str] = []
    excluded: list[tuple[str, str]] = []
    for entry in _dicts(affected.get("versions")):
        version_type = entry.get("versionType")
        if (version_type.strip().lower() if isinstance(version_type, str) else "") not in _READ_VERSION_TYPES:
            if default == "affected":
                return None
            continue
        ranged = "lessThan" in entry or "lessThanOrEqual" in entry
        if _status(entry) == "affected" or (ranged and entry.get("changes")):
            if ranged:
                if default == "affected" and entry.get("changes"):
                    return None
                ranges.extend(_affected_segments(entry, ecosystem) or ())
            else:
                text = entry.get("version")
                if isinstance(text, str) and version_order(ecosystem, text.strip()) is not None:
                    listed.append(text.strip())
                else:
                    read = comparator_ranges(text, ecosystem)
                    if read is not None:
                        ranges.extend(read[0])
                        listed.extend(read[1])
        elif default == "affected":
            span = _excluded(entry, ecosystem)
            if span is None:
                return None
            excluded.append(span)
    if default == "affected" and not _ends_where_its_ranges_end(ranges, excluded, listed):
        ranges = _gaps(excluded, ecosystem) + ranges
    return list(dict.fromkeys(ranges)), sorted(set(listed))


def _ends_where_its_ranges_end(ranges: list[Range], excluded: list[tuple[str, str]], listed: list[str]) -> bool:
    """True when a `defaultStatus: affected` block is read as its affected ranges alone:
    it excludes nothing, lists no single release, and every affected range read ends
    (`lessThan` or `lessThanOrEqual` a version). VulnCheck writes records this way:
    repomix's CVE-2026-59702 is affected from 0 below 1.14.1, default affected, and read
    with the default covering the rest it reported every repomix release, the current one
    at CRITICAL. Read strictly, the CVE format does make the default cover what the rows
    do not name, so this is a judgement: a range that repeats the default would say
    nothing. A range that ends at "*", or no range at all, still reads as every release.
    Since 2026-12-23."""
    return bool(ranges) and not excluded and not listed and all(
        row.fixed is not None or row.last_affected is not None for row in ranges)


# ---- severity --------------------------------------------------------------------------------


def nvd_severity(metrics: object) -> tuple[str, float | None, str]:
    """(bucket, CVSS 3.x base score or None, "nvd-cvss3" | "nvd-label" | "") for an
    NVD record's `metrics`: a 3.1 or 3.0 vector (NVD's Primary metric before a
    CNA's Secondary one), else a 4.0 metric's `baseSeverity`, else MEDIUM."""
    return _nvd_rating(metrics)[:3]


def _nvd_rating(metrics: object) -> tuple[str, float | None, str, str]:
    """`nvd_severity` and, where a 4.0 metric's label decided it, that label as NVD
    gave it (NONE, LOW, MEDIUM, HIGH or CRITICAL; the feed puts NONE and LOW at
    MEDIUM), which an entry keeps as `rated`; "" otherwise."""
    if not isinstance(metrics, dict):
        return "MEDIUM", None, "", ""
    for primary in (True, False):
        for key in ("cvssMetricV31", "cvssMetricV30"):
            for metric in _dicts(metrics.get(key)):
                if (metric.get("type") == "Primary") is not primary:
                    continue
                data = metric.get("cvssData")
                vector = data.get("vectorString") if isinstance(data, dict) else None
                score = cvss3_base_score(vector) if isinstance(vector, str) else None
                if score is not None:
                    return bucket(score), score, "nvd-cvss3", ""
    for primary in (True, False):
        for metric in _dicts(metrics.get("cvssMetricV40")):
            if (metric.get("type") == "Primary") is not primary:
                continue
            data = metric.get("cvssData")
            label = data.get("baseSeverity") if isinstance(data, dict) else None
            if isinstance(label, str) and label.strip().upper() in _LABELS:
                return _LABELS[label.strip().upper()], None, "nvd-label", label.strip().upper()
    return "MEDIUM", None, "", ""


# ---- records to feed entries -----------------------------------------------------------------


@dataclass
class Tally:
    """What a read found, record by record."""

    records: int = 0
    rejected: int = 0
    no_cna: int = 0       # no CNA affected data: CPE configurations only, or nothing
    with_cna: int = 0
    mapped: int = 0       # records that gave the feed at least one entry
    unmapped: int = 0     # records whose CNA data named nothing a row maps
    no_range: int = 0     # records that mapped, but whose versions could not be read
    entries: int = 0      # entries of either kind
    launch: int = 0       # of them, launch entries
    #: (vendor, product) as the CNA wrote them, per unmapped record naming them.
    unmapped_pairs: Counter[tuple[str, str]] = field(default_factory=Counter)
    #: The same, for the unmapped records of GitHub's CNA whose CVE OSV does not list
    #: (when the caller says which it lists): the repositories a reviewed row could map.
    github_unmapped_pairs: Counter[tuple[str, str]] = field(default_factory=Counter)
    #: What the registry lookup (step 4) did; None when it did not run.
    registry: RegistryTally | None = None


def _cna_data(cve: dict[str, Any]) -> list[dict[str, Any]]:
    blocks = _dicts(cve.get("affected"))
    cna = cve.get("sourceIdentifier")
    own = [block for block in blocks if block.get("source") == cna]
    return [data for block in (own or blocks) for data in _dicts(block.get("affectedData"))]


def record_packages(vuln: dict[str, Any], rows: Iterable[MapRow]) -> list[tuple[str, str, str]]:
    """(registry, name, how it was mapped) for each package one NVD record's CNA
    data names, sorted, whether or not its versions can be read; nothing for a
    rejected record. scripts/cve_watcher.py files a record on its package."""
    inner = vuln.get("cve")
    cve: dict[str, Any] = inner if isinstance(inner, dict) else vuln
    if str(cve.get("vulnStatus") or "").strip().lower() == "rejected":
        return []
    rows = tuple(rows)
    found: dict[tuple[str, str], tuple[str, str, str]] = {}
    for affected in _cna_data(cve):
        for mapped in map_packages(affected, rows):
            found.setdefault((mapped[0], canonical_name(mapped[0], mapped[1])), mapped)
    return [found[key] for key in sorted(found)]


def repo_record_ranges(vuln: dict[str, Any], repo: str, ecosystems: Iterable[str]) -> dict[str, list[Range]]:
    """The ranges one NVD record's CNA data states for the GitHub repository `repo`
    ("owner/name"), read on each of `ecosystems`' orders (`cna_ranges`): from the
    affected entries whose vendor and product are the repository's owner and name, as
    GitHub's CNA writes them for an advisory a repository publishes (n8n's CVE-2026-130167:
    vendor `n8n-io`, product `n8n`, `>= 2.49.0, < 3.2.2`). Nothing for a rejected record,
    and nothing in an ecosystem whose versions cannot be read.
    `advisory_feed.repo_advisory_entries` reads them as its `record`."""
    inner = vuln.get("cve")
    cve: dict[str, Any] = inner if isinstance(inner, dict) else vuln
    if str(cve.get("vulnStatus") or "").strip().lower() == "rejected":
        return {}
    owner, _slash, name = repo.partition("/")
    out: dict[str, list[Range]] = {}
    for affected in _cna_data(cve):
        vendor, product = affected.get("vendor"), affected.get("product")
        if not (isinstance(vendor, str) and isinstance(product, str)
                and vendor.strip().casefold() == owner.casefold() and product.strip().casefold() == name.casefold()):
            continue
        for ecosystem in ecosystems:
            read = cna_ranges(affected, ecosystem)
            if read is not None and read[0]:
                out.setdefault(ecosystem, []).extend(read[0])
    return out


def fetch_record(
    cve: str,
    *,
    api_key: str | None = None,
    opener: Opener | None = None,
    sleep: Callable[[float], None] | None = None,
    timeout: float = TIMEOUT,
) -> dict[str, Any] | None:
    """NVD's record of one CVE (the `cve` object of its API's answer to `cveId`), or None
    when NVD holds none. Retried as a page of `iter_pages` is; the caller paces a run of
    them (`_request_interval`).

    Raises:
        NvdUpdateError: NVD could not be read after `ATTEMPTS` tries, or answered with
            something that is not a JSON object.
    """
    from agent_audit_kit import __version__

    headers = {"User-Agent": f"agent-audit-kit/{__version__}"}
    if api_key:
        headers["apiKey"] = api_key
    page = _get_json({"cveId": cve}, headers, opener or _default_opener(), sleep or _default_sleep, timeout)
    for vuln in _dicts(page.get("vulnerabilities")):
        inner = vuln.get("cve")
        if isinstance(inner, dict) and inner.get("id") == cve:
            return inner
    return None


def _count_unmapped(data: list[dict[str, Any]], tally: Tally, github: bool = False) -> None:
    pairs = set()
    for affected in data:
        vendor, product = affected.get("vendor"), affected.get("product")
        pair = (vendor.strip() if isinstance(vendor, str) else "", product.strip() if isinstance(product, str) else "")
        if not (pair[0].lower() in _NAMELESS and pair[1].lower() in _NAMELESS):
            pairs.add(pair)
    tally.unmapped_pairs.update(pairs)
    if github:
        tally.github_unmapped_pairs.update(pairs)


def _is_github(cve: dict[str, Any]) -> bool:
    """Is the record GitHub's CNA's own?"""
    return str(cve.get("sourceIdentifier") or "").strip().lower() == GITHUB_CNA


def _launch_entries(launched: dict[tuple[str, str], tuple[LaunchRow, list[Range], list[str]]],
                    common: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for _, (row, found, listed) in sorted(launched.items()):
        unique = list(dict.fromkeys(found))
        out.append({
            "id": common["id"],
            "aliases": [],
            "ecosystem": LAUNCH,
            "name": f"{row.vendor}/{row.product}",
            "ranges": [_interval(r) for r in unique],
            "versions": sorted(set(listed)),
            "fixed": [r.fixed for r in unique if r.fixed is not None],
            **{key: common[key] for key in ("severity", "score", "scored_by", "rated", "modified", "url", "source", "cna")
               if key in common},
            **_kev_dates(common),
            "mapped_by": "map",
            "repo": row.repo,
            "match": {"commands": list(row.commands), "go_modules": list(row.go_modules), "images": list(row.images)},
        })
    return out


_GHSA_PATH_RE = re.compile(r"/(?:[^/]+/[^/]+/security/)?advisories/(GHSA(?:-[0-9a-z]{4}){3})/?")


def cited_advisories(cve: dict[str, Any]) -> list[str]:
    """The GHSA ids of the GitHub security advisories a CVE record (`cve`, the
    `vulnerabilities[].cve` object) cites among its `references`: a URL on github.com
    whose path is `/<owner>/<repo>/security/advisories/<GHSA id>` or
    `/advisories/<GHSA id>`, sorted and each once. Another host, or a GHSA id
    elsewhere in a URL, is not read."""
    found: set[str] = set()
    for reference in _dicts(cve.get("references")):
        url = reference.get("url")
        if not isinstance(url, str) or len(url) > 2048:
            continue
        try:
            parts = urllib.parse.urlsplit(url.strip())
        except ValueError:
            continue
        if parts.scheme in ("https", "http") and (parts.hostname or "") in ("github.com", "www.github.com"):
            match = _GHSA_PATH_RE.fullmatch(parts.path)
            if match:
                found.add(match.group(1))
    return sorted(found)


def record_entries(vuln: dict[str, Any], rows: Iterable[MapRow], tally: Tally | None = None,
                   launch_rows: Iterable[LaunchRow] = (), registry: RegistryLookup | None = None,
                   listed: Collection[str] = ()) -> list[dict[str, Any]]:
    """Feed entries for one NVD record (a `vulnerabilities[]` item, or its `cve`
    object), counted into `tally`: one per package a package row or packageURL
    names, and one per launch row (`launch_rows`) the record names, which carries
    `match`.

    Args:
        registry: The lookup `fetch` ran (step 4), asked about an entry of GitHub's
            CNA that maps to nothing else; None asks nothing.
        listed: CVE ids OSV already lists, left out of `Tally.github_unmapped_pairs`.
    """
    tally = tally if tally is not None else Tally()
    inner = vuln.get("cve")
    cve: dict[str, Any] = inner if isinstance(inner, dict) else vuln
    ident = cve.get("id")
    if not isinstance(ident, str) or not ident.startswith("CVE-"):
        return []
    tally.records += 1
    if str(cve.get("vulnStatus") or "").strip().lower() == "rejected":
        tally.rejected += 1
        return []
    data = _cna_data(cve)
    if not data:
        tally.no_cna += 1
        return []
    tally.with_cna += 1
    rows = tuple(rows)
    launch_rows = tuple(launch_rows)
    packages: dict[tuple[str, str], tuple[str, str, list[Range], list[str]]] = {}
    launched: dict[tuple[str, str], tuple[LaunchRow, list[Range], list[str]]] = {}
    github = _is_github(cve)
    any_mapped = False
    for affected in data:
        mapped = map_packages(affected, rows)
        launch = map_launch(affected, launch_rows) if launch_rows else None
        if not mapped and launch is None and registry is not None and github:
            mapped = registry.packages(ident, affected)
        for ecosystem, name, how in mapped:
            any_mapped = True
            read = cna_ranges(affected, ecosystem)
            if read is not None and (read[0] or read[1]):
                key = (ecosystem, canonical_name(ecosystem, name))
                _, _, found, versions = packages.setdefault(key, (name, how, [], []))
                found.extend(read[0])
                versions.extend(read[1])
        if launch is not None:
            any_mapped = True
            read = cna_ranges(affected, LAUNCH)
            if read is not None and (read[0] or read[1]):
                _, found_l, listed_l = launched.setdefault((_fold(launch.vendor), _fold(launch.product)),
                                                           (launch, [], []))
                found_l.extend(read[0])
                listed_l.extend(read[1])
    if not packages and not launched:
        if any_mapped:
            tally.no_range += 1
        else:
            tally.unmapped += 1
            _count_unmapped(data, tally, github and ident not in listed)
        return []
    severity, score, scored_by, rated = _nvd_rating(cve.get("metrics"))
    common: dict[str, Any] = {
        "id": ident,
        "aliases": [],
        "severity": severity,
        "score": score,
        "scored_by": scored_by,
        **({"rated": rated} if rated else {}),
        "modified": str(cve.get("lastModified") or ""),
        "url": f"https://nvd.nist.gov/vuln/detail/{ident}",
        "source": "nvd",
        "cna": str(cve.get("sourceIdentifier") or ""),
        **nvd_kev(cve),
    }
    cited = cited_advisories(cve)
    out: list[dict[str, Any]] = []
    for (ecosystem, _), (name, how, found, versions) in sorted(packages.items()):
        unique = list(dict.fromkeys(found))
        out.append({
            "id": ident,
            "aliases": [],
            **({"advisories": cited} if cited else {}),
            "ecosystem": ecosystem,
            "name": name,
            "ranges": [_interval(row) for row in unique],
            "versions": sorted(set(versions)),
            "fixed": [row.fixed for row in unique if row.fixed is not None],
            "severity": severity,
            "score": score,
            "scored_by": scored_by,
            **({"rated": rated} if rated else {}),
            "modified": common["modified"],
            "url": common["url"],
            "source": "nvd",
            "cna": common["cna"],
            **_kev_dates(common),
            "mapped_by": how,
        })
    launch_out = _launch_entries(launched, common)
    tally.mapped += 1
    tally.entries += len(out) + len(launch_out)
    tally.launch += len(launch_out)
    return out + launch_out


_KEV_DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def nvd_kev(cve: dict[str, Any]) -> dict[str, str]:
    """`{"kev_added": ..., "kev_due": ...}` from NVD's own `cisaExploitAdd` and
    `cisaActionDue`, which NVD copies onto a record CISA lists as known exploited;
    {} for a record without a readable `cisaExploitAdd`. An entry keeps them, so it
    is marked known exploited even where the catalog a scan reads predates the
    listing (`advisory_feed`, "Known exploited")."""
    added, due = cve.get("cisaExploitAdd"), cve.get("cisaActionDue")
    if not (isinstance(added, str) and _KEV_DAY_RE.fullmatch(added.strip())):
        return {}
    out = {"kev_added": added.strip()}
    if isinstance(due, str) and _KEV_DAY_RE.fullmatch(due.strip()):
        out["kev_due"] = due.strip()
    return out


def _kev_dates(common: dict[str, Any]) -> dict[str, Any]:
    return {key: common[key] for key in ("kev_added", "kev_due") if key in common}


def merged(entries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """One entry per package and CVE, the most recently modified (a record modified
    while it was paged appears twice), sorted."""
    best: dict[tuple[str, str, str], dict[str, Any]] = {}
    for entry in entries:
        key = (entry["ecosystem"], canonical_name(entry["ecosystem"], entry["name"]), entry["id"])
        if key not in best or str(entry.get("modified") or "") > str(best[key].get("modified") or ""):
            best[key] = entry
    return [best[key] for key in sorted(best)]


# ---- step 4: the repository GitHub's CNA names, asked of npm and PyPI ---------------------------

#: The CNA whose records the registry lookup reads: GitHub's writes a repository's owner
#: as `vendor`, its name as `product`, and for a repository advisory often no package.
GITHUB_CNA = "security-advisories@github.com"
NPM_REGISTRY = "https://registry.npmjs.org"
#: The `Accept` header npm answers with a package's abbreviated document: its releases
#: and their install metadata, without each release's full manifest.
NPM_ABBREVIATED = "application/vnd.npm.install-v1+json"
PYPI_REGISTRY = "https://pypi.org/pypi"
#: Seconds between registry requests: one a second.
REGISTRY_INTERVAL = 1.0
#: Repositories one `aak update` reads from the registries by default (`--registry-lookups`);
#: the rest wait for the next update, the most severe and newest records first.
REGISTRY_LOOKUPS = 100
#: npm search hits naming the repository whose package documents are read; past this the
#: repository is a review case and the rest are listed unread.
REGISTRY_MAX_CANDIDATES = 5
#: Results of the one npm search a repository gets: the most npm serves.
REGISTRY_SEARCH_SIZE = 250
#: The largest registry answer read, in bytes; a package document past it is listed unread.
REGISTRY_MAX_BYTES = 10_000_000
#: Days a cached answer is used before the repository is read again.
REGISTRY_CACHE_DAYS = 30
#: The largest cache file read; a larger one is ignored, and replaced at the next write.
REGISTRY_CACHE_MAX_BYTES = 20_000_000
REGISTRY_CACHE_FILE = "registry-repo-cache.json"
REGISTRY_CACHE_SCHEMA = "registry-repo-cache-v1"
REGISTRY_TIMEOUT = 30.0
REGISTRY_ATTEMPTS = 3
REGISTRY_BACKOFF = 2.0
# GitHub's own limits on an owner (39 letters, digits and inner hyphens) and a repository name.
_GITHUB_OWNER_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_GITHUB_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}")
# npm's `repository` shorthand for GitHub: `owner/name` with no host.
_NPM_SHORTHAND_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+")
# The hosts whose URLs in a PyPI project's links name a repository.
_CODE_HOSTS = ("github.com/", "gitlab.com/", "bitbucket.org/", "codeberg.org/")
_RANK = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}
# What one record's lookup came to, best first: a record counts once, as its best entry.
_OUTCOMES = ("mapped", "review", "unverifiable", "unread", "none")


class RegistryReadError(RuntimeError):
    """A registry answer that could not be read; the repository is tried again next time."""


class _TooLarge(Exception):
    """A registry answer over `REGISTRY_MAX_BYTES`."""


def registry_cache_path() -> Path:
    """Where `aak update` keeps the registry answers, in `paths.aak_home()`."""
    return aak_home() / REGISTRY_CACHE_FILE


def github_repo(affected: dict[str, Any]) -> tuple[str, str, str] | None:
    """(repository key, vendor, product) of one affected entry of GitHub's CNA: the
    repository `github.com/<vendor>/<product>` as `_repo_key` writes it, or None when
    the vendor or product is not a GitHub owner or repository name."""
    vendor, product = affected.get("vendor"), affected.get("product")
    if not isinstance(vendor, str) or not isinstance(product, str):
        return None
    vendor, product = vendor.strip(), product.strip()
    if not _GITHUB_OWNER_RE.fullmatch(vendor) or not _GITHUB_NAME_RE.fullmatch(product) or product in (".", ".."):
        return None
    return _repo_key(f"https://github.com/{vendor}/{product}"), vendor, product


def _on_github(key: str) -> bool:
    """Is a repository key, as `_repo_key` writes it, on github.com? Compares the host
    part whole, not a prefix of the text."""
    host, sep, _ = key.partition("/")
    return bool(sep) and host == "github.com"


def _repository(value: object) -> str:
    """The repository a package's metadata names, as `_repo_key` writes it, cut to
    `github.com/<owner>/<name>` on GitHub (a `/tree/main/sdk` or `/issues` path is the
    same repository); "" for none. npm's shorthands are read as npm reads them:
    `github:owner/name`, and a bare `owner/name`, are GitHub's."""
    if isinstance(value, dict):
        value = value.get("url")
    if not isinstance(value, str) or not value.strip():
        return ""
    text = value.strip()
    if text.lower().startswith("github:"):
        text = "github.com/" + text[len("github:"):]
    elif _NPM_SHORTHAND_RE.fullmatch(text):
        text = "github.com/" + text
    key = _repo_key(text)
    if not _on_github(key):
        return key
    parts = key.split("/")
    if len(parts) < 3 or not parts[1] or not parts[2]:
        return ""
    return "/".join(parts[:3])


def _folder(value: object) -> str:
    """The folder of its repository a package's metadata places it in: npm's
    `repository.directory`, else a GitHub URL's `/tree/<ref>/<path>`; "" for the
    repository's root. Such a package is one part of a repository that may hold
    others, so it never maps a record alone (`RegistryLookup.packages`)."""
    path = value.get("directory") if isinstance(value, dict) else None
    if not isinstance(path, str):
        url = value.get("url") if isinstance(value, dict) else value
        key = _repo_key(url)
        parts = key.split("/")
        path = "/".join(parts[5:]) if _on_github(key) and len(parts) > 5 and parts[3] == "tree" else ""
    return "/".join(part for part in path.replace("\\", "/").split("/") if part not in ("", "."))


@dataclass(frozen=True)
class Candidate:
    """One package a registry offered for a repository, as its own metadata describes it."""

    ecosystem: str               # "npm" or "PyPI"
    name: str
    repo: str                    # the repository it names ("" for none), cut as `_repository` cuts it
    versions: tuple[str, ...] = ()  # its releases, kept only when `repo` is the one looked up
    folder: str = ""             # the folder of `repo` it names (`_folder`), "" for the root


@dataclass(frozen=True)
class PairAnswer:
    """What npm and PyPI said about one repository, and when."""

    read_at: str                 # UTC, `2026-12-11T10:30:00Z`
    candidates: tuple[Candidate, ...]
    #: Packages that may name the repository but were not read: npm search hits past
    #: `REGISTRY_MAX_CANDIDATES`, and answers past `REGISTRY_MAX_BYTES`.
    unread: tuple[tuple[str, str], ...] = ()


@dataclass
class Review:
    """A repository no package maps alone: several name it and have a release in a
    record's range, or one does from a folder of it. Printed for a reviewed row,
    never mapped."""

    candidates: list[tuple[str, str, str]] = field(default_factory=list)  # (registry, name, folder)
    unread: list[tuple[str, str]] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)


@dataclass
class RegistryTally:
    """What the registry lookup did, record by record and repository by repository."""

    records: int = 0        # GitHub-CNA records with an entry that maps to nothing, OSV's aside
    osv_listed: int = 0     # such records whose CVE OSV already lists: not looked up
    pairs: int = 0          # the repositories (vendor, product pairs) the others name
    cached: int = 0         # of them, answered from the cache
    read: int = 0           # read from the registries this run
    failed: int = 0         # whose read failed (not cached: the next update tries again)
    deferred: int = 0       # past `--registry-lookups`, left for the next update
    requests: int = 0
    mapped: int = 0         # records mapped to the one package naming the repository
    review: int = 0         # records with several such packages, or one in a folder of the repository
    unverifiable: int = 0   # records whose candidates name no repository
    unread: int = 0         # records whose repository was not read (deferred or failed)
    reviews: dict[tuple[str, str], Review] = field(default_factory=dict)
    cache_error: str = ""   # why the cache could not be written, when it could not


def _answer_json(answer: PairAnswer) -> dict[str, Any]:
    return {
        "read_at": answer.read_at,
        "candidates": [{"ecosystem": c.ecosystem, "name": c.name, "repo": c.repo, "folder": c.folder,
                        "versions": list(c.versions)} for c in answer.candidates],
        "unread": [list(item) for item in answer.unread],
    }


def _strings_of(value: object) -> tuple[str, ...]:
    return tuple(v for v in value if isinstance(v, str)) if isinstance(value, list) else ()


def _parse_answer(raw: object) -> PairAnswer | None:
    """One cached answer, or None when it is not the shape `_answer_json` writes."""
    if not isinstance(raw, dict) or not isinstance(raw.get("read_at"), str):
        return None
    candidates = []
    for item in _dicts(raw.get("candidates")):
        ecosystem, name, repo, folder = item.get("ecosystem"), item.get("name"), item.get("repo"), item.get("folder")
        if ecosystem not in ("npm", "PyPI") or not isinstance(name, str) or not isinstance(repo, str) \
                or not isinstance(folder, str):
            return None
        candidates.append(Candidate(ecosystem, name, repo, _strings_of(item.get("versions")), folder))
    unread = []
    listed = raw.get("unread", [])
    if not isinstance(listed, list):
        return None
    for item in listed:
        if not (isinstance(item, list) and len(item) == 2 and all(isinstance(v, str) for v in item)):
            return None
        unread.append((item[0], item[1]))
    return PairAnswer(raw["read_at"], tuple(candidates), tuple(unread))


def _read_at(text: str) -> datetime | None:
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def load_registry_cache(path: Path, now: datetime) -> dict[str, PairAnswer]:
    """The cached answers read within `REGISTRY_CACHE_DAYS` of `now`, by repository key.

    A file that is not a regular file, is larger than `REGISTRY_CACHE_MAX_BYTES` or is
    not the cache's JSON is ignored, and an answer that is not its shape is dropped,
    so a damaged cache costs only lookups."""
    try:
        if not path.is_file() or path.stat().st_size > REGISTRY_CACHE_MAX_BYTES:
            return {}
        with path.open("rb") as handle:
            body = handle.read(REGISTRY_CACHE_MAX_BYTES + 1)
        if len(body) > REGISTRY_CACHE_MAX_BYTES:
            return {}
        data = json.loads(body)
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(data, dict) or data.get("schema") != REGISTRY_CACHE_SCHEMA:
        return {}
    pairs = data.get("pairs")
    oldest = now - timedelta(days=REGISTRY_CACHE_DAYS)
    out: dict[str, PairAnswer] = {}
    for key, raw in (pairs.items() if isinstance(pairs, dict) else ()):
        answer = _parse_answer(raw)
        when = _read_at(answer.read_at) if answer is not None else None
        if answer is not None and when is not None and oldest <= when <= now + timedelta(days=1):
            out[key] = answer
    return out


def write_registry_cache(path: Path, answers: dict[str, PairAnswer]) -> None:
    """Write the answers atomically; the old file stays on any failure.

    Raises:
        OSError: The file could not be written.
    """
    body = json.dumps({"schema": REGISTRY_CACHE_SCHEMA,
                       "pairs": {key: _answer_json(answers[key]) for key in sorted(answers)}},
                      separators=(",", ":"), sort_keys=True).encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".registry-repo-", suffix=".json", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(body)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _read_capped(response: Any) -> bytes:
    """A response body of at most `REGISTRY_MAX_BYTES`, read a mebibyte at a time.

    Raises:
        _TooLarge: The body is longer.
    """
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = response.read(min(1 << 20, REGISTRY_MAX_BYTES + 1 - size))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        size += len(chunk)
        if size > REGISTRY_MAX_BYTES:
            raise _TooLarge()


class RegistryLookup:
    """Step 4: the packages npm and PyPI hold for a repository GitHub's CNA names.

    `read` asks the registries about the repositories of the records `fetch`
    deferred (network, paced, bounded); `packages` then decides each affected entry
    from those answers alone; `finish` counts the records and writes the cache.
    """

    def __init__(self, *, limit: int, opener: Opener, sleep: Callable[[float], None], now: datetime,
                 cache_path: Path | None = None,
                 progress: Callable[[int, int], None] | None = None) -> None:
        from agent_audit_kit import __version__

        self.limit = limit
        self.opener = opener
        self.sleep = sleep
        self.now = now
        self.cache_path = cache_path or registry_cache_path()
        self.progress = progress
        self.headers = {"User-Agent": f"agent-audit-kit/{__version__}", "Accept": "application/json"}
        self.tally = RegistryTally()
        self.answers: dict[str, PairAnswer] = {}
        self._kept: dict[str, PairAnswer] = {}
        self._keys: dict[tuple[str, str], list[tuple[Any, ...]]] = {}
        self._outcome: dict[str, int] = {}

    # -- the network ------------------------------------------------------------------------------

    def _get(self, url: str, accept: str | None = None) -> Any:
        """The JSON document at `url`, or None for a 404, paced one request a second;
        `accept` replaces the `Accept` header (npm's abbreviated document).

        Raises:
            RegistryReadError: Anything but a document or a 404, after retries.
            _TooLarge: The answer is over `REGISTRY_MAX_BYTES`.
        """
        request = urllib.request.Request(url, headers={**self.headers, **({"Accept": accept} if accept else {})})
        for attempt in range(REGISTRY_ATTEMPTS):
            if self.tally.requests:
                self.sleep(REGISTRY_INTERVAL)
            self.tally.requests += 1
            try:
                with self.opener(request, timeout=REGISTRY_TIMEOUT) as response:
                    body = _read_capped(response)
                return json.loads(body)
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    return None
                if exc.code not in _RETRY_STATUSES or attempt == REGISTRY_ATTEMPTS - 1:
                    raise RegistryReadError(f"{url} answered HTTP {exc.code}") from exc
            except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
                if attempt == REGISTRY_ATTEMPTS - 1:
                    raise RegistryReadError(f"{url}: {type(exc).__name__}: {exc}") from exc
            except (ValueError, RecursionError) as exc:
                raise RegistryReadError(f"{url} answered something that is not JSON") from exc
            self.sleep(REGISTRY_BACKOFF * 2 ** attempt)
        raise RegistryReadError(url)  # pragma: no cover - the loop returns or raises

    def _npm(self, name: str, repo: str) -> Candidate | None:
        """npm's own document for `name`: the repository it names and its releases.

        A document over `REGISTRY_MAX_BYTES` (npm's `vite` was 39,064,262 bytes on
        2026-12-12, every release's manifest in full) is read in two smaller parts:
        the releases from the abbreviated document npm serves for
        `Accept: application/vnd.npm.install-v1+json` (2,378,132 bytes for `vite`,
        with no `repository`), and the repository from `/<name>/latest`, the newest
        release's manifest. Either one over the cap, or not a document, leaves the
        package not read.

        Raises:
            _TooLarge: The package could not be read under the cap.
        """
        url = f"{NPM_REGISTRY}/{urllib.parse.quote(name, safe='@')}"
        try:
            doc = source = self._get(url)
        except _TooLarge:
            doc = self._get(url, accept=NPM_ABBREVIATED)
            source = self._get(f"{url}/latest") if isinstance(doc, dict) else None
            if not isinstance(doc, dict) or not isinstance(source, dict):
                raise _TooLarge() from None
        if not isinstance(doc, dict) or not isinstance(source, dict):
            return None
        named = _repository(source.get("repository"))
        versions = doc.get("versions")
        releases = tuple(v for v in versions if isinstance(v, str)) if isinstance(versions, dict) else ()
        return Candidate("npm", name, named, releases if named == repo else (), _folder(source.get("repository")))

    def _pypi(self, name: str, repo: str) -> Candidate | None:
        """PyPI's JSON for `name`: the code-host repository its links name, and its releases."""
        doc = self._get(f"{PYPI_REGISTRY}/{urllib.parse.quote(name)}/json")
        info = doc.get("info") if isinstance(doc, dict) else None
        if not isinstance(info, dict):
            return None
        links = info.get("project_urls")
        urls = [info.get("home_page"), *(links.values() if isinstance(links, dict) else ())]
        named = [key for key in (_repository(url) for url in urls) if key.startswith(_CODE_HOSTS)]
        found = repo if repo in named else (named[0] if named else "")
        folder = next((f for f in (_folder(url) for url in urls if _repository(url) == found) if f), "")
        releases = doc.get("releases") if isinstance(doc, dict) else None
        versions = tuple(v for v, files in releases.items() if isinstance(v, str) and files) \
            if isinstance(releases, dict) else ()
        return Candidate("PyPI", str(info.get("name") or name), found, versions if found == repo else (), folder)

    def _read_pair(self, repo: str, product: str) -> PairAnswer:
        """Ask npm for `product`, PyPI for `product`, and npm's search for the packages
        whose repository link is `repo`; read each such package's own document."""
        candidates: list[Candidate] = []
        unread: list[tuple[str, str]] = []
        tried: set[str] = set()

        def npm(name: str) -> None:
            tried.add(name)
            try:
                found = self._npm(name, repo)
            except _TooLarge:
                unread.append(("npm", name))
                return
            if found is not None:
                candidates.append(found)

        if _registry_name("npm", product.lower()):
            npm(product.lower())
        if _registry_name("PyPI", product):
            try:
                found = self._pypi(product, repo)
            except _TooLarge:
                unread.append(("PyPI", product))
            else:
                if found is not None:
                    candidates.append(found)
        query = urllib.parse.urlencode({"text": product, "size": str(REGISTRY_SEARCH_SIZE)})
        try:
            search = self._get(f"{NPM_REGISTRY}/-/v1/search?{query}")
        except _TooLarge as exc:
            raise RegistryReadError(f"npm's search for {product} answered over {REGISTRY_MAX_BYTES:,} bytes") from exc
        hits: list[str] = []
        seen: set[str] = set()
        objects = _dicts(search.get("objects") if isinstance(search, dict) else None)
        for item in objects[:REGISTRY_SEARCH_SIZE]:  # what was asked for, whatever came back
            package = item.get("package")
            if not isinstance(package, dict):
                continue
            name, links = package.get("name"), package.get("links")
            link = links.get("repository") if isinstance(links, dict) else None
            if (isinstance(name, str) and _registry_name("npm", name) and name not in tried and name not in seen
                    and _repository(link) == repo):
                hits.append(name)
                seen.add(name)
        for name in hits[:REGISTRY_MAX_CANDIDATES]:
            npm(name)
        unread.extend(("npm", name) for name in hits[REGISTRY_MAX_CANDIDATES:])
        stamp_now = self.now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return PairAnswer(stamp_now, tuple(candidates), tuple(unread))

    def read(self, pending: Iterable[tuple[dict[str, Any], list[dict[str, Any]]]]) -> None:
        """Answer every repository the deferred records' entries name: from the cache
        when it holds a recent answer, else from the registries, at most `limit` of
        them, those of the most severe and most recently modified records first."""
        wanted: dict[str, tuple[int, str, str]] = {}
        for vuln, asks in pending:
            self.tally.records += 1
            inner = vuln.get("cve")
            cve: dict[str, Any] = inner if isinstance(inner, dict) else vuln
            rank = _RANK.get(nvd_severity(cve.get("metrics"))[0], 0)
            modified = str(cve.get("lastModified") or "")
            for affected in asks:
                pair = github_repo(affected)
                if pair is None:
                    continue
                repo, _, product = pair
                best = wanted.get(repo)
                if best is None or (rank, modified) > best[:2]:
                    wanted[repo] = (rank, modified, product)
        self.tally.pairs = len(wanted)
        cached = load_registry_cache(self.cache_path, self.now)
        self._kept = dict(cached)
        for repo in wanted:
            if repo in cached:
                self.answers[repo] = cached[repo]
                self.tally.cached += 1
        order = sorted((repo for repo in wanted if repo not in self.answers), key=lambda r: (wanted[r][:2], r),
                       reverse=True)
        todo = order[:self.limit]
        self.tally.deferred = len(order) - len(todo)
        if self.progress is not None and todo:
            self.progress(0, len(todo))
        for done, repo in enumerate(todo, 1):
            try:
                answer = self._read_pair(repo, wanted[repo][2])
            except RegistryReadError:
                self.tally.failed += 1
            else:
                self.answers[repo] = self._kept[repo] = answer
                self.tally.read += 1
            if self.progress is not None:
                self.progress(done, len(todo))

    # -- deciding, offline ------------------------------------------------------------------------

    def _in_range(self, candidate: Candidate, affected: dict[str, Any]) -> bool:
        """Has the candidate published a release inside the entry's range?"""
        read = cna_ranges(affected, candidate.ecosystem)
        if read is None:
            return False
        ranges, listed = read
        key = (candidate.ecosystem, candidate.name)
        keys = self._keys.get(key)
        if keys is None:
            keys = [k for k in (version_order(candidate.ecosystem, v) for v in candidate.versions) if k is not None]
            self._keys[key] = keys
        exact = {k for k in (version_order(candidate.ecosystem, v) for v in listed) if k is not None}
        return any(k in exact or any(r.admits_key(k) for r in ranges) for k in keys)

    def _settle(self, ident: str, outcome: str) -> None:
        rank = _OUTCOMES.index(outcome)
        if rank < self._outcome.get(ident, len(_OUTCOMES)):
            self._outcome[ident] = rank

    def packages(self, ident: str, affected: dict[str, Any]) -> list[tuple[str, str, str]]:
        """The one package npm or PyPI holds for this entry's repository, as
        (registry, name, "registry-repo"); else nothing, and the record counted as a
        review case, unverifiable, unread or none.

        A candidate is accepted when its own metadata names the repository and it has
        a release in the entry's range. Only one accepted candidate, with no package
        left unread, maps, and only when it names the repository's root. Several are a
        review case, even when one of them is named as the repository is: npm holds
        copies of `auth-fetch-mcp` and `mcp-server-circleci` republished under other
        scopes with the original's repository field, and a name never decides which
        package a record concerns. One in a folder of the repository is a review case
        too: misskey-dev/misskey's record is about its server, which npm does not
        hold, and npm's `misskey-js` is the SDK in its `packages/misskey-js`.

        The one exception is a monorepo package named as the record's product and
        kept in a folder of that name: an accepted candidate whose name and folder's
        last segment both equal the product, compared case-folded, maps (how =
        "registry-repo-folder") when it is the only such candidate, none at the root
        is accepted and no package was left unread, whatever other folders of the
        repository were accepted. vitejs/vite's CVE-2026-140097 names product `vite`;
        npm's `vite` names `packages/vite` of github.com/vitejs/vite, and npm's
        `create-vite`, the scaffolding tool in `packages/create-vite`, is accepted
        too. `misskey-js` is not named `misskey`, and stays a review case."""
        pair = github_repo(affected)
        answer = self.answers.get(pair[0]) if pair is not None else None
        if pair is None or answer is None:
            self._settle(ident, "unread" if pair is not None else "none")
            return []
        repo, vendor, product = pair
        accepted = [c for c in answer.candidates if c.repo == repo and self._in_range(c, affected)]
        if len(accepted) == 1 and not answer.unread and not accepted[0].folder:
            self._settle(ident, "mapped")
            return [(accepted[0].ecosystem, accepted[0].name, "registry-repo")]
        named = [c for c in accepted if c.folder and _fold(c.name) == _fold(product)
                 == _fold(c.folder.rsplit("/", 1)[-1])]
        if len(named) == 1 and not answer.unread and all(c.folder for c in accepted):
            self._settle(ident, "mapped")
            return [(named[0].ecosystem, named[0].name, "registry-repo-folder")]
        if accepted or answer.unread:
            self._settle(ident, "review")
            review = self.tally.reviews.setdefault((vendor, product), Review())
            for candidate in [(c.ecosystem, c.name, c.folder) for c in accepted]:
                if candidate not in review.candidates:
                    review.candidates.append(candidate)
            for left in answer.unread:
                if left not in review.unread:
                    review.unread.append(left)
            if ident not in review.cves:
                review.cves.append(ident)
            return []
        self._settle(ident, "unverifiable" if any(not c.repo for c in answer.candidates) else "none")
        return []

    def finish(self) -> RegistryTally:
        """Count each record once, as its best entry, and write the cache."""
        counts = Counter(_OUTCOMES[rank] for rank in self._outcome.values())
        self.tally.mapped, self.tally.review = counts["mapped"], counts["review"]
        self.tally.unverifiable, self.tally.unread = counts["unverifiable"], counts["unread"]
        if self.tally.read:
            try:
                write_registry_cache(self.cache_path, self._kept)
            except OSError as exc:
                self.tally.cache_error = f"{type(exc).__name__}: {exc}"
        return self.tally


def _record_id(vuln: dict[str, Any]) -> str:
    inner = vuln.get("cve")
    cve: dict[str, Any] = inner if isinstance(inner, dict) else vuln
    ident = cve.get("id")
    return ident if isinstance(ident, str) else ""


def _registry_asks(vuln: dict[str, Any], rows: tuple[MapRow, ...],
                   launch_rows: tuple[LaunchRow, ...]) -> list[dict[str, Any]]:
    """The affected entries of one record of GitHub's CNA that map to nothing and name a
    GitHub repository: what step 4 asks the registries about. Empty for any other record."""
    inner = vuln.get("cve")
    cve: dict[str, Any] = inner if isinstance(inner, dict) else vuln
    ident = cve.get("id")
    if (not isinstance(ident, str) or not ident.startswith("CVE-") or not _is_github(cve)
            or str(cve.get("vulnStatus") or "").strip().lower() == "rejected"):
        return []
    return [affected for affected in _cna_data(cve)
            if github_repo(affected) is not None and not map_packages(affected, rows)
            and (not launch_rows or map_launch(affected, launch_rows) is None)]


# ---- reading NVD -------------------------------------------------------------------------------


def stamp(moment: datetime) -> str:
    """A time as NVD's API takes it: `2026-10-30T09:21:55.000`, UTC."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def _get_json(query: dict[str, str], headers: dict[str, str], opener: Opener, sleep: Callable[[float], None],
              timeout: float) -> dict[str, Any]:
    """One page of NVD's CVE API for `query`, retried on a rate limit, a server
    error or a broken read."""
    request = urllib.request.Request(f"{NVD_API}?{urllib.parse.urlencode(query)}", headers=headers)
    for attempt in range(ATTEMPTS):
        try:
            with opener(request, timeout=timeout) as response:
                data = json.loads(response.read())
            if not isinstance(data, dict):
                raise ValueError("an NVD page that is not a JSON object")
            return data
        except urllib.error.HTTPError as exc:
            if exc.code not in _RETRY_STATUSES or attempt == ATTEMPTS - 1:
                raise NvdUpdateError(f"NVD answered HTTP {exc.code}") from exc
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            if attempt == ATTEMPTS - 1:
                raise NvdUpdateError(f"{type(exc).__name__}: {exc}") from exc
        sleep(BACKOFF * 2 ** attempt)
    raise NvdUpdateError("NVD could not be read")  # pragma: no cover - the loop returns or raises


def _request_interval(api_key: str | None) -> float:
    """Seconds between two requests to NVD: six without a key, as NVD asks."""
    return REQUEST_INTERVAL_WITH_KEY if api_key else REQUEST_INTERVAL


def iter_pages(
    params: dict[str, str],
    *,
    api_key: str | None = None,
    opener: Opener | None = None,
    sleep: Callable[[float], None] | None = None,
    page_size: int = PAGE_SIZE,
    timeout: float = TIMEOUT,
) -> Iterator[dict[str, Any]]:
    """Every page of one NVD query, paced and retried, read so that a record that
    leaves the query's results while it is paged moves no other record out of reach.

    NVD sorts a query's records by `published`, oldest first, and a record NVD changes
    leaves a `lastModified` window, so every record after it moves down one index.
    Read upward, the record that moves onto an index already read is never read. So
    after the first page, whose `totalResults` says where the top is, the pages are
    read from the top index down: a record that leaves moves only records already
    read, onto indexes still to read, which reads them twice and misses none. Once
    the total has changed, the first page is read again at the end, as records may
    have moved onto it. A total that grows (a record that joined the results, which a
    window ending in the past should not get) moves the part already read up by as
    much: right for a record that joined below that part, while one that joined among
    the records already read is not read. A record that leaves from the first page,
    matched by one that joins above it before the next page, leaves the total as it was,
    and the record moved onto the first page is not read. A page shorter than asked,
    inside the results, sets the size of the pages asked for after it. Callers read a
    record more than once, and keep one copy.

    Raises:
        NvdUpdateError: A page could not be read after `ATTEMPTS` tries, a page was
            not NVD's shape, a page inside the results was empty, or the query ran
            past `MAX_PAGES`.
    """
    from agent_audit_kit import __version__

    opener = opener or _default_opener()
    pause = sleep or _default_sleep
    headers = {"User-Agent": f"agent-audit-kit/{__version__}"}
    if api_key:
        headers["apiKey"] = api_key

    def read(start: int, size: int) -> tuple[dict[str, Any], int, int]:
        query = {**params, "resultsPerPage": str(size), "startIndex": str(start)}
        page = _get_json(query, headers, opener, pause, timeout)
        vulnerabilities = page.get("vulnerabilities")
        found = page.get("totalResults")
        if not isinstance(vulnerabilities, list) or isinstance(found, bool) or not isinstance(found, int):
            raise NvdUpdateError("an NVD page without `vulnerabilities` and `totalResults`")
        return page, len(vulnerabilities), found

    page, got, first = read(0, page_size)
    yield page
    size = _next_size(page_size, got, min(page_size, first))
    bottom, total, top, moved, pages = got, first, first, False, 1
    while top > (0 if moved else bottom):
        if pages >= MAX_PAGES:
            raise NvdUpdateError(f"more than {MAX_PAGES} pages")
        pause(_request_interval(api_key))
        start = max(0 if moved else bottom, top - size)
        page, got, found = read(start, size)
        pages += 1
        top += max(0, found - total)
        total = found
        moved = moved or total != first
        yield page
        wanted = min(top, total) - start
        if got >= wanted:
            top = start
        else:
            size = _next_size(size, got, wanted)


def _next_size(size: int, got: int, wanted: int) -> int:
    """The page size to ask for after a page that gave `got` records of the `wanted`
    the request's range holds: NVD's own when it served fewer (a page it cut short)."""
    if got >= wanted:
        return size
    if not got:
        raise NvdUpdateError("an empty NVD page inside the results")
    return got


#: The `Tally` fields one record adds to: every one but the registry's.
_COUNTED = tuple(item.name for item in fields(Tally) if item.name != "registry")


def _share(tally: Tally) -> tuple[Any, ...]:
    """What one record added to a fresh `tally`, compact: each count, and each
    Counter as its items."""
    return tuple(tuple(value.items()) if isinstance(value, Counter) else value
                 for value in (getattr(tally, name) for name in _COUNTED))


def _add_share(tally: Tally, share: tuple[Any, ...]) -> None:
    for name, value in zip(_COUNTED, share):
        if isinstance(value, tuple):
            getattr(tally, name).update(dict(value))
        else:
            setattr(tally, name, getattr(tally, name) + value)


class _Copy(NamedTuple):
    """What the newest copy of one record read gave the feed."""

    entries: tuple[dict[str, Any], ...]
    share: tuple[Any, ...]              # its part of the tally (`_share`); () while it waits for step 4
    asks: tuple[dict[str, Any], ...]    # step 4's questions about it, kept only while it waits
    waiting: dict[str, Any] | None      # the record itself, kept only while it waits for step 4
    osv_listed: bool                    # it asked step 4, but OSV lists its CVE


class _Copies:
    """Each record `fetch` read, once: its newest copy.

    A query read top-down reads some records twice, and a top-up reads a newer copy of
    a record NVD changed after the query read it. Each record is converted and counted
    from the copy with the latest `lastModified`, so the entries and the tally hold it
    once, as NVD last showed it. Most records give no entry and one of a few shares,
    so a copy that gives no entry is kept once for all the records it is equal to: a
    120-day window holds about 100,000 records."""

    def __init__(self, rows: tuple[MapRow, ...], launches: tuple[LaunchRow, ...], listed: frozenset[str],
                 lookups: bool) -> None:
        self.rows, self.launches, self.listed, self.lookups = rows, launches, listed, lookups
        self.modified: dict[str, str] = {}
        self.copies: dict[str, _Copy] = {}
        self.same: dict[_Copy, _Copy] = {}

    def take(self, page: dict[str, Any]) -> None:
        for vuln in _dicts(page.get("vulnerabilities")):
            ident = _record_id(vuln)
            inner = vuln.get("cve")
            modified = str((inner if isinstance(inner, dict) else vuln).get("lastModified") or "")
            if ident in self.modified and modified <= self.modified[ident]:
                continue
            self.modified[ident] = modified
            asks = _registry_asks(vuln, self.rows, self.launches) if self.lookups else []
            if asks and ident not in self.listed:
                self.copies[ident] = _Copy((), (), tuple(asks), vuln, False)
                continue
            scratch = Tally()
            entries = record_entries(vuln, self.rows, scratch, self.launches, listed=self.listed)
            copy = _Copy(tuple(entries), _share(scratch), (), None, bool(asks))
            self.copies[ident] = copy if entries else self.same.setdefault(copy, copy)

    def counted(self) -> tuple[Tally, list[dict[str, Any]], list[tuple[dict[str, Any], list[dict[str, Any]]]], int]:
        """(the tally, the entries, the records waiting for step 4 with their questions,
        the records that asked step 4 but whose CVE OSV lists), in the order first read."""
        tally, osv_listed = Tally(), 0
        entries: list[dict[str, Any]] = []
        waiting: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
        for copy in self.copies.values():
            if copy.waiting is not None:
                waiting.append((copy.waiting, list(copy.asks)))
                continue
            _add_share(tally, copy.share)
            entries.extend(copy.entries)
            osv_listed += copy.osv_listed
        return tally, entries, waiting, osv_listed


@dataclass(frozen=True)
class Fetched:
    """What one read of NVD gave the feed."""

    entries: list[dict[str, Any]]
    tally: Tally
    window: dict[str, Any]
    pages: int = 0


def _default_clock() -> datetime:
    """The time now, in UTC: where a top-up query ends (tests replace it)."""
    return datetime.now(timezone.utc)


def _top_up(copies: _Copies, since: datetime, *, clock: Callable[[], datetime], api_key: str | None,
            opener: Opener | None, sleep: Callable[[float], None] | None, page_size: int) -> tuple[datetime, int]:
    """Read the records NVD changed from `since` to now into `copies`, again while a
    read spans more than one page, at most `TOP_UPS` times: (where the last read ended,
    the pages read). A record NVD changed while the window was paged left it, read or
    not; each read starts where the one before ended, so every record NVD last changed
    before the end returned is read, and one it changes later is the next update's."""
    pause = sleep or _default_sleep
    pages = 0
    for _ in range(TOP_UPS):
        if stamp(clock()) <= stamp(since):
            break
        pause(_request_interval(api_key))
        until = clock()
        read = 0
        query = {"lastModStartDate": stamp(since), "lastModEndDate": stamp(until)}
        for page in iter_pages(query, api_key=api_key, opener=opener, sleep=sleep, page_size=page_size):
            read += 1
            copies.take(page)
        pages += read
        since = until
        if read <= 1:
            break
    return since, pages


def fetch(
    days: int = DEFAULT_DAYS,
    *,
    api_key: str | None = None,
    opener: Opener | None = None,
    sleep: Callable[[float], None] | None = None,
    now: datetime | None = None,
    rows: Iterable[MapRow] | None = None,
    progress: Callable[[int, int], None] | None = None,
    page_size: int = PAGE_SIZE,
    launch_rows: Iterable[LaunchRow] | None = None,
    known: Collection[str] = (),
    registry_lookups: int = 0,
    registry_opener: Opener | None = None,
    registry_progress: Callable[[int, int], None] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> Fetched:
    """Read every NVD record modified in the last `days` days into feed entries, and
    then the records NVD changed while they were read (`_top_up`).

    Network; called by `aak update`, never by a scan.

    Args:
        days: The window, 1 to `MAX_WINDOW_DAYS`.
        api_key: NVD's API key, sent as the `apiKey` header; None reads without one.
        opener: Opens a request; `urllib.request.urlopen` by default.
        sleep: Waits between requests and before a retry; `time.sleep` by default.
        now: Where the window's own query ends (tests pin it); the top-ups move the
            window's end to where the last of them ended.
        rows: The reviewed map; `load_package_map()` by default.
        progress: Called with (pages read, pages expected) after each page of the
            window's own query.
        page_size: Records a page.
        launch_rows: The reviewed launch rows; `load_launch_map()` by default.
        known: CVE ids OSV already lists (ids and aliases): step 4 does not look their
            records up, and `Tally.github_unmapped_pairs` leaves them out.
        registry_lookups: Step 4's bound, the repositories read from npm and PyPI this
            run (`RegistryLookup`); 0, the default, skips the step.
        registry_opener: Opens a registry request; `urllib.request.urlopen` by default.
        registry_progress: Called with (repositories read, repositories to read).
        clock: The time now, read where a top-up ends; `datetime.now` in UTC by default.

    Raises:
        ValueError: `days` is outside the API's window.
        NvdUpdateError: NVD could not be read; nothing is returned. A registry that
            cannot be read costs only its repositories, counted in `Tally.registry`.
    """
    if not 1 <= days <= MAX_WINDOW_DAYS:
        raise ValueError(f"days must be 1 to {MAX_WINDOW_DAYS}, not {days}")
    end = now or datetime.now(timezone.utc)
    begin = end - timedelta(days=days)
    map_rows = load_package_map() if rows is None else tuple(rows)
    launches = load_launch_map() if launch_rows is None else tuple(launch_rows)
    listed = frozenset(known)
    copies = _Copies(map_rows, launches, listed, registry_lookups > 0)
    pages = 0
    params = {"lastModStartDate": stamp(begin), "lastModEndDate": stamp(end)}
    for page in iter_pages(params, api_key=api_key, opener=opener, sleep=sleep, page_size=page_size):
        pages += 1
        copies.take(page)
        if progress is not None:
            progress(pages, max(pages, math.ceil(int(page.get("totalResults") or 0) / page_size)))
    until, topped = _top_up(copies, end, clock=clock or _default_clock, api_key=api_key, opener=opener,
                            sleep=sleep, page_size=page_size)
    pages += topped
    tally, entries, pending, osv_listed = copies.counted()
    if registry_lookups > 0:
        registry = RegistryTally()
        if pending:
            lookup = RegistryLookup(limit=registry_lookups, opener=registry_opener or _default_opener(),
                                    sleep=sleep or _default_sleep, now=end, progress=registry_progress)
            lookup.read(pending)
            for vuln, _ in pending:
                entries.extend(record_entries(vuln, map_rows, tally, launches, registry=lookup, listed=listed))
            registry = lookup.finish()
        registry.osv_listed = osv_listed
        tally.registry = registry
    window = {
        "field": "lastModified",
        "start": begin.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end": until.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "days": days,
    }
    return Fetched(entries=merged(entries), tally=tally, window=window, pages=pages)


__all__ = [
    "Candidate",
    "DEFAULT_DAYS",
    "Fetched",
    "GITHUB_CNA",
    "LAUNCH",
    "LaunchRow",
    "MAX_WINDOW_DAYS",
    "MapRow",
    "NvdUpdateError",
    "PACKAGE_MAP",
    "PairAnswer",
    "REGISTRY_LOOKUPS",
    "RegistryLookup",
    "RegistryReadError",
    "RegistryTally",
    "Review",
    "Tally",
    "cna_ranges",
    "comparator_ranges",
    "fetch",
    "fetch_record",
    "github_repo",
    "iter_pages",
    "load_launch_map",
    "load_package_map",
    "load_registry_cache",
    "map_launch",
    "map_package",
    "map_packages",
    "merged",
    "nvd_severity",
    "purl_package",
    "record_entries",
    "record_packages",
    "registry_cache_path",
    "repo_record_ranges",
    "stamp",
    "write_registry_cache",
]
