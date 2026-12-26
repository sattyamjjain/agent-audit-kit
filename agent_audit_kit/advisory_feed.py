"""The offline advisory feed read by AAK-KNOWN-VULN-001.

On 0.6.28 a project that locked vLLM 0.31.1, MLflow 3.16.0 or OpenHands SDK
1.51.0 passed every rule, although each had an advisory published that week: a
scan knew a vulnerable release only through a hand-written pin, the bundled
`vuln_db.json` held no Python entries, and `aak update` downloaded OSV's complete
PyPI and npm exports for the malicious-release feed and kept nothing but their
`MAL-` records. This feed keeps the advisory records from the same downloads,
and AAK-KNOWN-VULN-001 matches them against every version a scan resolves. The
same downloads include OSV's crates.io, Go, Maven, NuGet, RubyGems, Packagist and
SwiftURL exports, so a Cargo.lock, a go.mod, a pom.xml, a Gradle build or lockfile, a
.csproj or packages.lock.json, a Gemfile.lock, a composer.lock and a Package.resolved
are judged the same way, each registry's versions in its own order
(`malicious_feed.version_order`). `aak update --ecosystems` reads a subset; a
registry it skips keeps the bundled file's entries (`Collector.keep_bundled_entries`).

Load order, as `malicious_feed` reads its feed: the cached feed at
`advisories.json` in `AAK_HOME` (`~/.agent-audit-kit/` by default) when it exists
and parses, else the bundled
`data/advisories.json`. A scan never touches the network. `aak update` rebuilds
the cached copy with a `Collector` fed by `malicious_feed.refresh(on_record=...)`,
so each export is downloaded and read once for both feeds.

What is kept
------------
A record that is not `MAL-`, not withdrawn, and has, for the export's registry,
an `ECOSYSTEM` or `SEMVER` range or a list of affected versions (a GIT range
names commits, which no lockfile records). A package block RustSec marks as
informational (`database_specific.informational`: `unmaintained`, `unsound` or
`notice`, 521 of the 3,055 crates.io records on 2026-11-07) is left out: RustSec
files those as notices, cargo-audit reports them as warnings, and this feed lists
vulnerabilities. For each package a record names:

* `id`, `aliases` (CVE, GHSA and PYSEC ids), `modified` and the osv.dev `url`;
* `ranges`: every range's events sorted by version, as OSV's specification
  evaluates them, and read into intervals: from an `introduced` to the next
  `fixed` (exclusive) or `last_affected` (inclusive), or open. The order a
  record writes is not trusted: PYSEC records list `last_affected` 7.2.0, 6.1.0,
  5.3.0 (instack), which read in that order would admit every 6.x and 7.x.
* `versions`: the record's listed affected versions that no interval covers. A
  record whose only range is a git range lists its versions only there. On
  2026-10-29 the two exports listed 1.40 million versions, nearly all inside a
  range: keeping them made the cached file 22.7 MB, leaving them out 9.2 MB.
* `fixed`: the intervals' fixed releases.
* `severity`, `score` and `scored_by`: the CVSS 3.x base score computed from the
  record's vector, CRITICAL at 9.0 or more, HIGH from 7.0, else MEDIUM; without
  a 3.x vector, GitHub's label (`database_specific.severity`: CRITICAL and HIGH
  as they are, MODERATE and LOW as MEDIUM); without either, MEDIUM. A CVSS 4.0
  vector is not scored. The file has no LOW: a finding reads a score below 4.0,
  or a LOW label kept as `rated`, as LOW (`Advisory.level`). The score is the
  record's: vLLM's GHSA-h3rc-j82p-2c3h carries GitHub's 8.1 (AC:H), while NVD
  scored the same CVE 9.8.
* `rated`: only where GitHub's label decided `severity`, the label as GitHub gave
  it (LOW, MODERATE, HIGH or CRITICAL), so a finding names GitHub's word and not
  the bucket. A feed written before the field existed has none, and a finding on
  a label-scored MEDIUM then says "MODERATE or LOW". NVD entries carry it the
  same way for the `baseSeverity` label of a CVSS 4.0 metric (`nvd_feed`).

A cached file larger than `MAX_FEED_BYTES` keeps only HIGH and CRITICAL records,
and those CISA lists as known exploited, and records that in `severity_floor`.

The bundled file
----------------
From 0.6.40 each release cut rebuilds the bundled file
(`scripts/refresh_bundled_advisories.py`, run by `make bundled-feeds`) from the
same OSV exports and NVD read, through this `Collector`, keeping only the
packages in the bundle's lane (`bundled_lane: "agent"`): the packages the
scanner's pin tables name, and the agent, MCP and model-runtime names
`scripts/refresh_bundled_malicious.py`'s `agent_lane` admits (a name token such as
`mcp`, `agent`, `langchain`, `gradio` or `vllm`, a compound such as `mcpserver`,
or a typosquat of an agent-host dependency), the `@modelcontextprotocol` npm
scope, the packages earlier bundles held that the lane does not admit (the
script's `EXTRA_PACKAGES`: MLflow, SurrealDB, lmdeploy, ...), and the agent, MCP and
LLM packages whose names hold no token (its `AGENT_PACKAGES`: LangGraph, the Go and
Rust MCP SDKs, smolagents, ...). On 2026-12-06 that
was 3,298 OSV, 708 NVD and 25 launch entries for 443 packages, 1.6 MB. From
0.7.4 it also keeps, in any package, every entry the KEV catalog lists (see
"Known exploited"): on 2026-12-12 that added 299 OSV and 5 NVD entries in 210
packages outside the lane (Drupal, Struts, Jenkins, Salt, CefSharp, Vite, ...),
143,167 bytes, for 3,785 OSV, 790 NVD and 34 launch entries, 1,890,565 bytes. It
is written in the cached form
(`entries`) and kept under `BUNDLED_ADVISORY_MAX_BYTES` of the script by the same
cut to HIGH and CRITICAL, which keeps the KEV-listed entries too. Through 0.6.39
it held five OSV records as OSV returned them (`records`), which `parse_feed`
still reads.

NVD's CNA records
-----------------
OSV can lag a CNA by days: IBM's Langflow OSS CVEs of 28-29 Oct 2026 had no OSV
package record while NVD already carried IBM's affected ranges. Both files hold
a second list, `nvd`, of entries `nvd_feed` converts from NVD's records of CNA
version data, in the same shape with `source: "nvd"`, and the cached file the
window they were read for (`nvd_window`). An NVD entry is dropped when an OSV
entry for the same package already names its CVE, by id or alias
(`without_osv_twins`): OSV's ranges win. `aak update` fills the list from NVD;
when that read fails or is skipped (`--nvd-days 0`), it keeps the list scans read
before: the cached feed's, else the bundled one (`Collector.keep_cached_nvd`).

A third list, `launch`, holds the NVD entries that a reviewed launch row maps to
software a project starts rather than installs from a registry (`nvd_feed`'s
"What a project launches"): the same shape plus `repo` and `match`, read into
`AdvisoryFeed.launch` for AAK-KNOWN-VULN-002, and kept and cut as `nvd` is. A
cached feed written before AAK read a list (0.6.29 wrote neither `nvd` nor
`launch`) has no key for it, and the bundled list stands in for that one until
`aak update` writes it (`AdvisoryFeed.bundled_lists`).

Advisories a project publishes on its own repository
----------------------------------------------------
Some projects publish security advisories on their GitHub repository, with no CVE
id, and OSV and NVD may never carry them: LiteLLM published 27 between 16 and 18
Dec 2026, two of them CRITICAL, none with a CVE id, and OSV returned nothing for
litellm 1.114.0 on 21 Dec, so 0.7.13 reported nothing for a release in which any
virtual key could read the proxy's credentials. For the packages the reviewed rows
of `data/repo_advisory_sources.json` name (`load_repo_sources`), the bundled file
holds a fourth list, `repo_advisories`: the advisories each repository published
for them, read from GitHub's REST API by `scripts/refresh_bundled_advisories.py`
when the bundled file is built and converted by `repo_advisory_entries` into the
entries' shape, with `source: "repo"` and the `repo` that published it, which a
finding names (`Advisory.label`). A row is dropped when an OSV or NVD entry for the
same package names its GHSA id or its CVE (`without_twins`), so it drops out of a
scan's reading once either source carries the advisory. `aak update` makes no call
for it: the feed it writes has no `repo_advisories` key, and a scan reads the
bundled list beside it (`parse_feed`'s `fallback`, named in `bundled_lists`).

Known exploited
---------------
On 0.7.3 a project that locked vite 8.3.6 gave no vite finding, offline or after
`aak update --ecosystems npm`, though CISA had added Vite's CVE-2026-140097 to its
Known Exploited Vulnerabilities catalog on 11 Dec 2026 with a due date of 14 Dec:
the feed rated each record by CVSS or GitHub's label and never read KEV. A slim
copy of CISA's catalog (`KEV_URL`) now sits beside the feed: `kev.json` in
`AAK_HOME`, which `aak update` writes with one GET, else the bundled
`data/kev.json`, which `scripts/refresh_bundled_kev.py` writes at each release
cut. Per entry it keeps `cveID`, `vendorProject`, `product`, `dateAdded`,
`dueDate`, `knownRansomwareCampaignUse` and the GHSA ids its `notes` name, with
the catalog's `catalogVersion`, `dateReleased` and when AAK read it (`read_at`).

An advisory is KEV-listed when any of its ids, aliases included, is an entry's
`cveID` or one of its GHSA ids; NVD's own `cisaExploitAdd` and `cisaActionDue`,
which `nvd_feed` keeps on the entries it converts, stand in when the catalog does
not list the CVE. Such an advisory's `level` is CRITICAL whatever its score (its
`severity` stays the record's, which `label` names), and its label ends with
"; CISA KEV, added <dateAdded>, due <dueDate>", the wording the runtime advisory
table uses, and "; ransomware use known" when CISA says so. A feed `aak update`
writes records the catalog it read in `kev_catalog`. A missing or unreadable
catalog leaves every advisory at its own severity; `known_vulns` then files one
INFO note (`KevCatalog.problem`).

One flaw, several ids
---------------------
A PYSEC record and its GHSA twin describe one flaw, and both are in the PyPI
export. On lookup a record that is not GHSA is dropped when a GHSA record for
the same package names it, is named by it or shares a CVE id with it, and its id
joins that GHSA record's aliases. A GHSA record is never merged into another:
grouping every record that shares any id, transitively, folded distinct GitHub
advisories together through a PYSEC record that named two of them (21 groups on
2026-10-29; python-jose's GHSA-6c5p-j8vq-pqhj was reported only as
GHSA-3qf3-8w2g-rqmx, so its own range was never read).
"""

from __future__ import annotations

import json
import math
import os
import re
import tempfile
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import AbstractSet, Any, Callable, Iterable, Mapping, Sequence

from agent_audit_kit.malicious_feed import (
    ECOSYSTEMS,
    OSV_EXPORT,
    FeedError,
    Range,
    _optional,
    _strings,
    canonical_name,
    version_key,
    version_order,
)
from agent_audit_kit.paths import aak_home

#: Every registry this feed reads: the malicious-release feed's, from the same exports.
ADVISORY_ECOSYSTEMS = ECOSYSTEMS

BUNDLED_FEED: Path = Path(__file__).parent / "data" / "advisories.json"
FEED_FILE_NAME = "advisories.json"
#: A cached feed larger than this keeps only HIGH and CRITICAL records.
MAX_FEED_BYTES = 60_000_000
#: The severity buckets, lowest first.
SEVERITIES = ("MEDIUM", "HIGH", "CRITICAL")
_GITHUB_LABELS = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "MEDIUM"}
#: The labels an entry's `rated` may hold: GitHub's, and the `baseSeverity` of NVD's
#: CVSS 4.0 metric (`nvd_feed`), which adds NONE.
RATED_LABELS = frozenset({"CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW", "NONE"})
#: What a label-scored MEDIUM stands for when the entry predates `rated`: the
#: labels the feed puts at MEDIUM, so a finding never says the source said MEDIUM.
_UNRATED_GITHUB = {"MEDIUM": "MODERATE or LOW"}
_UNRATED_NVD = {"MEDIUM": "MEDIUM or lower"}
#: The `rated` labels a finding reports at LOW (`Advisory.rates_low`).
LOW_LABELS = frozenset({"LOW", "NONE"})
_RANGE_TYPES = ("ECOSYSTEM", "SEMVER")
#: The `ecosystem` of a launch entry, and the order its versions are read in:
#: semver 2.0 after a leading `v` is dropped, which `malicious_feed.version_order`
#: gives every scheme but PyPI.
LAUNCH = "launch"

#: CISA's Known Exploited Vulnerabilities catalog, which `aak update` reads with one GET.
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
BUNDLED_KEV: Path = Path(__file__).parent / "data" / "kev.json"
KEV_FILE_NAME = "kev.json"
#: The largest catalog `aak update` reads and the largest kev.json a scan reads: the
#: catalog was 1,937,523 bytes, 1,826 entries, on 2026-12-12.
KEV_MAX_BYTES = 20_000_000
#: Seconds `aak update` waits for the catalog.
KEV_TIMEOUT = 120.0
_KEV_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_KEV_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
_GHSA_RE = re.compile(r"(?<![0-9A-Za-z-])GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}(?![0-9A-Za-z])", re.I)

#: The reviewed packages whose project publishes advisories on its own GitHub repository.
REPO_SOURCES: Path = Path(__file__).parent / "data" / "repo_advisory_sources.json"
#: The `source` of an entry read from a project's repository advisories (`repo_advisory_entries`).
REPO = "repo"
#: The lists a cached feed may predate, which `parse_feed` then reads from the bundled file.
BORROWED_LISTS = ("nvd", "launch", "repo_advisories")
#: GitHub's ecosystem names, as a repository advisory's `vulnerabilities` give them.
_REPO_ECOSYSTEMS = {"pip": "PyPI", "npm": "npm", "rust": "crates.io", "go": "Go", "maven": "Maven",
                    "nuget": "NuGet", "rubygems": "RubyGems", "composer": "Packagist", "swift": "SwiftURL"}
_REPO_URL_RE = re.compile(r"https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100})")
_CONSTRAINT_RE = re.compile(r"(>=|<=|<|=)\s*([0-9A-Za-z][0-9A-Za-z.+!_-]{0,63})")
_PATCHED_RE = re.compile(r"(?<![0-9A-Za-z.])[0-9][0-9A-Za-z.+!_-]{0,63}")
_REPO_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}")
#: A release with no suffix, the only end `_by_release_line` reads a release line from.
_PLAIN_RELEASE_RE = re.compile(r"(\d{1,9})\.(\d{1,9})\.(\d{1,9})")


def cache_path() -> Path:
    """Where `aak update` keeps the rebuilt feed, in `paths.aak_home()` (read at
    call time, so a changed HOME or AAK_HOME, as the tests set one, is honoured)."""
    return aak_home() / FEED_FILE_NAME


# ---- severity ------------------------------------------------------------------------------

_CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
# Privileges Required weighs more when the scope changes.
_CVSS3_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(value: float, version: str) -> float:
    """CVSS's Roundup: the smallest number with one decimal not below `value`.
    3.1 defines it on integers to avoid floating-point error; 3.0 used a plain
    ceiling."""
    if version == "3.0":
        return math.ceil(value * 10) / 10
    whole = round(value * 100_000)
    if whole % 10_000 == 0:
        return whole / 100_000
    return (math.floor(whole / 10_000) + 1) / 10


def cvss3_base_score(vector: str) -> float | None:
    """The base score of a CVSS 3.0 or 3.1 vector (`CVSS:3.1/AV:N/...`), or None
    when it is not one."""
    parts = vector.strip().split("/")
    if parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, value = part.partition(":")
        if not sep:
            return None
        metrics[key] = value
    try:
        scope = metrics["S"]
        weight = {key: table[metrics[key]] for key, table in _CVSS3_WEIGHTS.items()}
        privileges = _CVSS3_PR[scope][metrics["PR"]]
    except KeyError:
        return None
    iss = 1 - (1 - weight["C"]) * (1 - weight["I"]) * (1 - weight["A"])
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * weight["AV"] * weight["AC"] * privileges * weight["UI"]
    total = impact + exploitability if scope == "U" else 1.08 * (impact + exploitability)
    return _roundup(min(total, 10.0), parts[0][5:])


def bucket(score: float) -> str:
    """The severity bucket of a CVSS base score."""
    return "CRITICAL" if score >= 9.0 else "HIGH" if score >= 7.0 else "MEDIUM"


def record_severity(record: dict[str, Any]) -> tuple[str, float | None, str]:
    """(bucket, CVSS 3.x base score or None, what decided it: "cvss3", "github"
    or "") for one OSV record."""
    for entry in _dicts(record.get("severity")):
        if entry.get("type") == "CVSS_V3" and isinstance(entry.get("score"), str):
            score = cvss3_base_score(entry["score"])
            if score is not None:
                return bucket(score), score, "cvss3"
    label = github_label(record)
    if label:
        return _GITHUB_LABELS[label], None, "github"
    return "MEDIUM", None, ""


def github_label(record: dict[str, Any]) -> str:
    """GitHub's own label for one OSV record (`database_specific.severity`,
    upper-cased: LOW, MODERATE, MEDIUM, HIGH or CRITICAL), or "" for none we read.
    The feed file has no LOW level, so `record_severity` puts LOW and MODERATE at
    MEDIUM; an entry keeps the label as `rated`, so a finding can say what GitHub
    said, and a LOW one reports at LOW (`Advisory.level`)."""
    specific = record.get("database_specific")
    label = specific.get("severity") if isinstance(specific, dict) else None
    return label.upper() if isinstance(label, str) and label.upper() in _GITHUB_LABELS else ""


# ---- converting OSV records -------------------------------------------------------------------


def intervals(events: object, ecosystem: str) -> list[Range]:
    """One OSV range's events as intervals, evaluated as OSV's specification does.

    The events are sorted by version ("0" first); an `introduced` opens an
    interval unless one is open, the next `fixed` (exclusive) or `last_affected`
    (inclusive) closes it, and one still open at the end stays open. `limit`
    events, which only git ranges use, are not read. When a version cannot be
    placed in the registry's order the events are read as written.
    """
    rows: list[tuple[str, str]] = []
    for event in events if isinstance(events, list) else ():
        if not isinstance(event, dict):
            continue
        for kind in ("introduced", "fixed", "last_affected"):
            value = event.get(kind)
            if isinstance(value, str) and value.strip():
                rows.append((kind, value.strip()))
                break
    keys = [None if value == "0" else version_order(ecosystem, value) for _, value in rows]
    if all(key is not None or value == "0" for key, (_, value) in zip(keys, rows)):
        order = sorted(range(len(rows)), key=lambda i: (keys[i] is not None, keys[i] or ()))
        rows = [rows[i] for i in order]
    out: list[Range] = []
    start: str | None = None
    for kind, value in rows:
        if kind == "introduced":
            if start is None:
                start = value
        elif start is not None:
            fixed, last = (value, None) if kind == "fixed" else (None, value)
            out.append(Range(start, fixed, last, ecosystem))
            start = None
    if start is not None:
        out.append(Range(start, None, None, ecosystem))
    return out


def _dicts(value: object) -> list[dict[str, Any]]:
    """The objects of a JSON list; nothing for anything else, so one odd field costs
    only its record."""
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _interval(row: Range) -> dict[str, str]:
    out = {"introduced": row.introduced}
    if row.fixed is not None:
        out["fixed"] = row.fixed
    if row.last_affected is not None:
        out["last_affected"] = row.last_affected
    return out


def _is_informational(affected: dict[str, Any]) -> bool:
    """Does RustSec mark this block as a notice rather than a vulnerability?"""
    specific = affected.get("database_specific")
    return isinstance(specific, dict) and bool(specific.get("informational"))


def advisory_entries(record: object, ecosystem: str) -> list[dict[str, Any]]:
    """Feed entries, one per package, for one OSV advisory record on `ecosystem`.

    A `MAL-` record belongs to the malicious-release feed, and a withdrawn
    record gives none; so does a package with neither a readable range nor a
    listed version. A record that names one package in several `affected`
    blocks (one per release line) gives one entry with all their intervals.
    """
    if not isinstance(record, dict) or record.get("withdrawn"):
        return []
    ident = record.get("id")
    if not isinstance(ident, str) or not ident.strip() or ident.startswith("MAL-"):
        return []
    severity, score, scored_by = record_severity(record)
    aliases = sorted({a for a in _strings(record.get("aliases")) if a.strip() and a != ident})
    packages: dict[str, tuple[str, list[Range], set[str]]] = {}
    for affected in _dicts(record.get("affected")):
        package = affected.get("package")
        name = package.get("name") if isinstance(package, dict) else None
        if not isinstance(package, dict) or package.get("ecosystem") != ecosystem:
            continue
        if not isinstance(name, str) or not name.strip() or _is_informational(affected):
            continue
        _, found, listed = packages.setdefault(canonical_name(ecosystem, name), (name.strip(), [], set()))
        for spec in _dicts(affected.get("ranges")):
            if spec.get("type") in _RANGE_TYPES:
                found.extend(intervals(spec.get("events"), ecosystem))
        listed.update(v.strip() for v in _strings(affected.get("versions")) if v.strip())
    out: list[dict[str, Any]] = []
    for name, found, listed in packages.values():
        unique = list(dict.fromkeys(found))
        extra = sorted(v for v in listed if not any(row.admits(v) for row in unique))
        if not (unique or extra):
            continue
        out.append({
            "id": ident,
            "aliases": aliases,
            "ecosystem": ecosystem,
            "name": name,
            "ranges": [_interval(row) for row in unique],
            "versions": extra,
            "fixed": [row.fixed for row in unique if row.fixed is not None],
            "severity": severity,
            "score": score,
            "scored_by": scored_by,
            **({"rated": github_label(record)} if scored_by == "github" else {}),
            "modified": str(record.get("modified") or ""),
            "url": f"https://osv.dev/vulnerability/{ident}",
        })
    return out


# ---- the feed ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Advisory:
    """One flaw in one package, as the feed lists it."""

    id: str
    aliases: tuple[str, ...]
    ecosystem: str
    name: str
    ranges: tuple[Range, ...]
    versions: frozenset[str]          # version keys (`version_key`) of the listed versions
    fixed: tuple[str, ...]
    severity: str                     # "CRITICAL", "HIGH" or "MEDIUM"
    score: float | None
    scored_by: str                    # "cvss3", "github", "nvd-cvss3", "nvd-label" or ""
    modified: str
    url: str
    source: str = "osv"               # "osv", "nvd" for a CNA record NVD carries, "repo" for a project's own advisory
    kev_added: str | None = None      # the day CISA's KEV catalog added the flaw, when it lists it
    kev_due: str | None = None        # the catalog's due date
    kev_ransomware: bool = False      # the catalog says ransomware campaigns use it ("Known")
    rated: str = ""                   # the label as its source gave it, where a label decided `severity`
    repo: str = ""                    # "owner/name" of the repository that published it, for "repo"

    @property
    def ids(self) -> frozenset[str]:
        return frozenset((self.id,) + self.aliases)

    @property
    def level(self) -> str:
        """The severity a finding on this advisory carries: CRITICAL when CISA's KEV
        catalog lists the flaw as exploited, whatever its score; LOW when its source
        rates it LOW (`rates_low`); else `severity`.

        `severity` has no LOW (`SEVERITIES`): it is MEDIUM for a CVSS 3.x score
        below 4.0 and for GitHub's LOW label, so a feed written by any release reads
        the same. Through 0.7.16 a finding carried that MEDIUM, and an advisory
        GitHub rates LOW, or one scored 3.1, was reported as MEDIUM."""
        if self.kev_added:
            return "CRITICAL"
        return "LOW" if self.severity == "MEDIUM" and self.rates_low else self.severity

    @property
    def rates_low(self) -> bool:
        """Does the source rate this advisory LOW? Its CVSS 3.x base score is below
        4.0, or, where a label decided `severity`, the label it kept as `rated` is
        LOW (GitHub's or NVD's) or NONE (NVD's CVSS 4.0 label for no impact).

        An entry written before `rated` existed, with a label and no score, cannot
        say whether GitHub said LOW or MODERATE (`_UNRATED_GITHUB`), so it stays
        MEDIUM; and so does an unscored one."""
        if self.scored_by in ("cvss3", "nvd-cvss3") and self.score is not None:
            return self.score < 4.0
        return self.scored_by in ("github", "nvd-label") and self.rated in LOW_LABELS

    @property
    def cves(self) -> tuple[str, ...]:
        """The CVE ids among the advisory's id and aliases, sorted."""
        return tuple(sorted(i for i in self.ids if i.startswith("CVE-")))

    def matches(self, version: str) -> bool:
        """Is `version` (as a lockfile, a pin or a dist-info writes it) affected?"""
        if version_key(self.ecosystem, version) in self.versions:
            return True
        key = version_order(self.ecosystem, version)
        return key is not None and any(row.admits_key(key) for row in self.ranges)

    def fix_for(self, version: str) -> str | None:
        """The release that fixes `version`: the fixed end of the interval it falls
        in, else the lowest fixed release above it, else None (none is listed)."""
        key = version_order(self.ecosystem, version)
        if key is None:
            return None
        for row in self.ranges:
            if row.fixed is not None and row.admits_key(key):
                return row.fixed
        above: list[tuple[tuple[Any, ...], str]] = []
        for fixed in self.fixed:
            fixed_key = version_order(self.ecosystem, fixed)
            if fixed_key is not None and fixed_key > key:
                above.append((fixed_key, fixed))
        return min(above)[1] if above else None

    def last_affected_for(self, version: str) -> str | None:
        """The last affected release of the interval `version` falls in, when that
        interval is closed by one rather than by a fix (a CNA's `lessThanOrEqual`)."""
        key = version_order(self.ecosystem, version)
        if key is None:
            return None
        for row in self.ranges:
            if row.last_affected is not None and row.admits_key(key):
                return row.last_affected
        return None

    def kev_text(self) -> str:
        """`; CISA KEV, added 2026-12-11, due 2026-12-14` for a KEV-listed advisory,
        as the runtime advisory table words it, with `; ransomware use known` when
        the catalog says so; "" for any other."""
        if not self.kev_added:
            return ""
        due = f", due {self.kev_due}" if self.kev_due else ""
        return f"; CISA KEV, added {self.kev_added}{due}" + ("; ransomware use known" if self.kev_ransomware else "")

    def label(self) -> str:
        """The advisory's ids and score as a finding names them:
        `GHSA-h3rc-j82p-2c3h (CVE-2026-115915, CVSS 3.x 8.1)`, for an NVD
        entry `CVE-2026-110186 (NVD CNA record, CVSS 3.x 9.8)`, and for one a
        project published on its own repository `GHSA-6g5v-v6mm-qqfv (advisory on
        github.com/BerriAI/litellm, CVSS 3.x 9.9)`, ending with `kev_text` for a
        KEV-listed one."""
        if self.scored_by in ("cvss3", "nvd-cvss3") and self.score is not None:
            rated = f"CVSS 3.x {self.score:.1f}"
        elif self.scored_by == "github":
            rated = f"GitHub rates it {self.rated or _UNRATED_GITHUB.get(self.severity, self.severity)}"
        elif self.scored_by == "nvd-label":
            rated = f"NVD rates it {self.rated or _UNRATED_NVD.get(self.severity, self.severity)}"
        else:
            rated = "unscored"
        ids = sorted(self.aliases, key=lambda i: (not i.startswith("CVE-"), i))
        origin = (["NVD CNA record"] if self.source == "nvd"
                  else [f"advisory on github.com/{self.repo}"] if self.source == REPO and self.repo else [])
        return f"{self.id} ({', '.join(origin + ids + [rated])}{self.kev_text()})"


def _grouped(rows: list[Advisory]) -> tuple[Advisory, ...]:
    """One report per flaw, never two GitHub advisories as one (see the module's
    "One flaw, several ids"): a record that is not GHSA and twins a GHSA record
    adds its id to that record's aliases and is not reported itself."""
    ghsa = [row for row in rows if row.id.startswith("GHSA-")]
    twins: dict[str, set[str]] = {row.id: set() for row in ghsa}
    out: list[Advisory] = []
    for row in rows:
        if row.id.startswith("GHSA-"):
            continue
        cves = set(row.cves)
        matched = [g for g in ghsa if row.id in g.ids or g.id in row.ids or cves & set(g.cves)]
        for g in matched:
            twins[g.id].add(row.id)
        if not matched:
            out.append(row)
    out.extend(replace(g, aliases=tuple(sorted(set(g.aliases) | twins[g.id]))) for g in ghsa)
    return tuple(sorted(out, key=lambda a: a.id))


def _advisory(ecosystem: str, raw: dict[str, Any]) -> Advisory:
    score = raw.get("score")
    severity = raw.get("severity")
    return Advisory(
        id=str(raw["id"]),
        aliases=_strings(raw.get("aliases")),
        ecosystem=ecosystem,
        name=str(raw["name"]),
        ranges=tuple(
            Range(r["introduced"], _optional(r.get("fixed")), _optional(r.get("last_affected")), ecosystem)
            for r in raw.get("ranges") or ()
            if isinstance(r, dict) and isinstance(r.get("introduced"), str)
        ),
        versions=frozenset(version_key(ecosystem, v) for v in _strings(raw.get("versions"))),
        fixed=_strings(raw.get("fixed")),
        severity=severity if severity in SEVERITIES else "MEDIUM",
        score=float(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else None,
        scored_by=str(raw.get("scored_by") or ""),
        modified=str(raw.get("modified") or ""),
        url=str(raw.get("url") or ""),
        source=raw["source"] if raw.get("source") in ("nvd", REPO) else "osv",
        kev_added=_kev_date(raw.get("kev_added")),
        kev_due=_kev_date(raw.get("kev_due")) if _kev_date(raw.get("kev_added")) else None,
        rated=raw["rated"] if isinstance(raw.get("rated"), str) and raw["rated"] in RATED_LABELS else "",
        repo=raw["repo"] if raw.get("source") == REPO and isinstance(raw.get("repo"), str)
        and _REPO_NAME_RE.fullmatch(raw["repo"]) else "",
    )


def _kev_date(value: object) -> str | None:
    """A KEV date as the catalog writes it (`2026-12-11`), or None for anything else."""
    return value if isinstance(value, str) and _KEV_DATE_RE.fullmatch(value) else None


@dataclass(frozen=True)
class LaunchAdvisory:
    """One NVD record's flaw in software a project launches, and how it is launched."""

    advisory: Advisory                # its versions read on semver (`nvd_feed.LAUNCH`)
    repo: str                         # `github.com/owner/repo`, "" when the row names none
    commands: tuple[str, ...]         # file names an MCP config's `command` runs, lower case
    go_modules: tuple[str, ...]       # Go module paths, lower case
    images: tuple[str, ...]           # image names, lower case


def _launch_advisory(raw: dict[str, Any], kev: KevCatalog | None = None) -> LaunchAdvisory | None:
    """A launch entry as parsed, marked when `kev` lists it; None for one with no
    id, name or `match`."""
    match = raw.get("match")
    if not isinstance(raw.get("id"), str) or not raw["id"] or not isinstance(raw.get("name"), str):
        return None
    if not isinstance(match, dict):
        return None

    def names(key: str) -> tuple[str, ...]:
        return tuple(v.strip().lower() for v in _strings(match.get(key)) if v.strip())

    repo = raw.get("repo")
    advisory = _advisory(LAUNCH, raw)
    return LaunchAdvisory(
        advisory=kev.mark(advisory) if kev is not None else advisory,
        repo=repo.strip().lower() if isinstance(repo, str) else "",
        commands=names("commands"),
        go_modules=names("go_modules"),
        images=names("images"),
    )


def without_osv_twins(
    osv_rows: list[dict[str, Any]], nvd_rows: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], int]:
    """(the NVD entries no OSV entry already covers, how many were dropped).

    An NVD entry is a twin when an OSV entry for the same package names its CVE,
    as its id or an alias: OSV's ranges win.
    """
    named: set[tuple[str, str, str]] = set()
    for row in osv_rows:
        ecosystem, name = row.get("ecosystem"), row.get("name")
        if ecosystem not in ADVISORY_ECOSYSTEMS or not isinstance(name, str):
            continue
        key = canonical_name(ecosystem, name)
        for ident in (row.get("id"), *_strings(row.get("aliases"))):
            if isinstance(ident, str):
                named.add((ecosystem, key, ident))
    kept = [
        row for row in nvd_rows
        if not (row.get("ecosystem") in ADVISORY_ECOSYSTEMS and isinstance(row.get("name"), str)
                and (row["ecosystem"], canonical_name(row["ecosystem"], row["name"]), row.get("id")) in named)
    ]
    return kept, len(nvd_rows) - len(kept)


# ---- advisories a project publishes on its own repository -----------------------------------------


@dataclass(frozen=True)
class RepoSource:
    """One reviewed row of `data/repo_advisory_sources.json`: a package, and the GitHub
    repository whose security advisories name it."""

    ecosystem: str   # the feed's registry name ("PyPI", "npm", ...)
    name: str
    repo: str        # "owner/name"


def load_repo_sources(path: Path | None = None) -> tuple[RepoSource, ...]:
    """The reviewed rows, in file order. A row for a registry the feed does not read,
    without a name or a `reviewed` date, or whose `repo` is not a github.com repository
    URL, is left out, so one bad row costs only itself; an unreadable file gives none."""
    try:
        data = json.loads((path or REPO_SOURCES).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    out: list[RepoSource] = []
    for row in _dicts(data.get("rows") if isinstance(data, dict) else None):
        ecosystem, name, repo = row.get("ecosystem"), row.get("name"), row.get("repo")
        found = _REPO_URL_RE.fullmatch(repo) if isinstance(repo, str) else None
        if (ecosystem in ADVISORY_ECOSYSTEMS and isinstance(name, str) and name.strip() and found
                and isinstance(row.get("reviewed"), str) and _KEV_DATE_RE.fullmatch(row["reviewed"])):
            out.append(RepoSource(ecosystem, name.strip(), f"{found.group(1)}/{found.group(2)}"))
    return tuple(out)


def repo_version_range(text: object) -> Range | str | None:
    """One `vulnerable_version_range` of a GitHub repository advisory, as an interval or
    one listed version; None when it cannot be read.

    GitHub writes comma-separated constraints, the way OSV's GHSA records read them:
    `< 1.108.21` (every release below), `>= 1.109.0, < 1.111.1`, `<= 4.4.0` (that
    release included), `>= 4.0.1, <= 4.4.0`, `= 2.1.0` (that release alone). A
    lower bound written `>` names no release an interval can start at, and two bounds
    on one side contradict each other, so neither is read.
    """
    if not isinstance(text, str) or not text.strip():
        return None
    low: str | None = None
    fixed: str | None = None
    last: str | None = None
    exact: str | None = None
    for part in text.split(","):
        found = _CONSTRAINT_RE.fullmatch(part.strip())
        if found is None:
            return None
        op, version = found.group(1), found.group(2)
        if op == ">=" and low is None:
            low = version
        elif op == "<" and fixed is None and last is None:
            fixed = version
        elif op == "<=" and fixed is None and last is None:
            last = version
        elif op == "=" and exact is None:
            exact = version
        else:
            return None
    if exact is not None:
        return exact if low is None and fixed is None and last is None else None
    return Range(low or "0", fixed, last, "")


def _repo_severity(advisory: dict[str, Any]) -> tuple[str, float | None, str, str]:
    """(bucket, CVSS 3.x score or None, what decided it, GitHub's label where the
    label decided) for one repository advisory, as `record_severity` decides an OSV
    record's: the CVSS 3.x score computed from its vector, else GitHub's label, else
    MEDIUM. A CVSS 4.0 vector is not scored."""
    severities = advisory.get("cvss_severities")
    for metric in (severities.get("cvss_v3") if isinstance(severities, dict) else None, advisory.get("cvss")):
        vector = metric.get("vector_string") if isinstance(metric, dict) else None
        score = cvss3_base_score(vector) if isinstance(vector, str) else None
        if score is not None:
            return bucket(score), score, "cvss3", ""
    label = advisory.get("severity")
    label = label.upper() if isinstance(label, str) else ""
    if label in _GITHUB_LABELS:
        return _GITHUB_LABELS[label], None, "github", label
    return "MEDIUM", None, "", ""


def _closed_at_patch(row: Range, patched: list[str]) -> Range:
    """`row`, ended at its patched release when its range names no end.

    A maintainer can write a range with no upper bound beside a patched release
    (LiteLLM's GHSA-mpqq-3cc5-fgh2: `>= 1.86.0`, patched in 1.86.3), and read as written
    it would report every later release, the fixed ones included. GitHub's OSV records
    take the fix from the patched release, so the range ends there, as long as the
    vulnerability names exactly one and the range admits it; otherwise the range stays
    as written.
    """
    if row.fixed is not None or row.last_affected is not None or len(patched) != 1:
        return row
    (fix,) = patched
    if fix == row.introduced or not row.admits(fix):
        return row
    return Range(row.introduced, fix, None, row.ecosystem)


def _by_release_line(ranges: list[Range], stated: Iterable[Range] = ()) -> list[Range]:
    """`ranges`, with each range that has no start begun at the release line after the one
    the range below it ends on, or lower where the advisory's CVE record says so.

    A project that keeps several release lines can publish one fixed release per line, each
    as a range with no start: n8n wrote `< 1.123.112` beside `< 2.50.19` on 23 Dec 2026.
    Read as written the second range admits 1.123.112, the first range's fix, so every fixed
    1.x release would be reported; GitHub's reviewed copies of such advisories start the
    later line at its first release. So when two or more ranges have no start and each ends
    at a plain x.y.z release on a minor line of its own, the ends are sorted, the lowest
    keeps its open start, and each later one starts at the next line after the end below it:
    the next major where the two ends' majors differ (1.123.112 then 2.50.19 gives 2.0.0),
    else the next minor (2.49.7 then 2.50.2 gives 2.50.0). A range left with no release in
    it is dropped. A range with a start is kept as read, and is not an end below another.
    Two ends on one minor line, or an end with a pre-release or other suffix, say nothing
    about where a line begins, so every range then stays as read.

    `stated` are the ranges the advisory's CVE record gives for the package
    (`repo_advisory_entries`' `record`). Where one ends at the same release as a range
    this reading starts, and starts below the start it infers on the registry's order
    (`_stated_start`), the range starts there: n8n's advisory for CVE-2026-130167 writes
    `< 3.2.2` after `< 2.48.3`, read from 3.0.0, while the CVE record GitHub's CNA filed
    for it states `>= 2.49.0, < 3.2.2`, and npm has no 3.x release, so `n8n` 2.49.0 to
    2.50.20 went unreported. A stated start at or above the inferred one changes nothing,
    nor does one with no start or one this registry cannot order, and nor does a stated
    range for a range this reading leaves as read: the record only lowers a start the
    reading guessed. The inferred start never passes the range's end, so a stated start
    below it always leaves a release in the range, and a range the guess left empty (`<
    2.50.0` after `< 2.49.7`) is kept from a stated `>= 2.49.8, < 2.50.0`.
    """
    stated = tuple(stated)
    ends: list[tuple[tuple[int, int, int], Range]] = []
    for row in ranges:
        if row.introduced != "0":
            continue
        end = row.fixed if row.fixed is not None else row.last_affected
        found = _PLAIN_RELEASE_RE.fullmatch(end) if end is not None else None
        if found is None:
            return ranges
        ends.append(((int(found.group(1)), int(found.group(2)), int(found.group(3))), row))
    if len(ends) < 2 or len({key[:2] for key, _ in ends}) != len(ends):
        return ranges
    ends.sort(key=lambda pair: pair[0])
    starts: dict[Range, tuple[tuple[int, int, int], tuple[int, int, int]]] = {}
    for (below, _), (upper, row) in zip(ends, ends[1:]):
        starts[row] = ((below[0] + 1, 0, 0) if upper[0] != below[0] else (below[0], below[1] + 1, 0), upper)
    out: list[Range] = []
    for row in ranges:
        if row not in starts:
            out.append(row)
            continue
        start, upper = starts[row]
        guessed = ".".join(map(str, start))
        lower = _stated_start(row, guessed, stated)
        if lower is not None:
            out.append(Range(lower, row.fixed, row.last_affected, row.ecosystem))
        elif start < upper or (row.fixed is None and start == upper):
            out.append(Range(guessed, row.fixed, row.last_affected, row.ecosystem))
    return out


def _stated_start(row: Range, guessed: str, stated: Iterable[Range]) -> str | None:
    """The lowest start a `stated` range with `row`'s end gives, when it sits below
    `guessed` on `row`'s registry's order; None otherwise. A stated range with no start
    ("0") says nothing about where a line begins."""
    ceiling = version_order(row.ecosystem, guessed)
    best: tuple[tuple[Any, ...], str] | None = None
    for other in stated:
        if other.introduced == "0" or (other.fixed, other.last_affected) != (row.fixed, row.last_affected):
            continue
        key = version_order(row.ecosystem, other.introduced)
        if key is None or ceiling is None or key >= ceiling or (best is not None and key >= best[0]):
            continue
        best = (key, other.introduced)
    return best[1] if best is not None else None


def _repo_packages(
    advisory: dict[str, Any], wanted: AbstractSet[tuple[str, str]]
) -> tuple[dict[tuple[str, str], tuple[list[Range], list[str], list[str]]], dict[str, set[str]]]:
    """(each `wanted` package's ranges, listed and patched releases as `advisory` gives
    them, every package name it names in each ecosystem, wanted or not)."""
    packages: dict[tuple[str, str], tuple[list[Range], list[str], list[str]]] = {}
    named: dict[str, set[str]] = {}
    for vulnerability in _dicts(advisory.get("vulnerabilities")):
        package = vulnerability.get("package")
        package = package if isinstance(package, dict) else {}
        github, name = package.get("ecosystem"), package.get("name")
        ecosystem = _REPO_ECOSYSTEMS.get(github) if isinstance(github, str) else None
        if ecosystem is None or not isinstance(name, str):
            continue
        key = (ecosystem, canonical_name(ecosystem, name))
        named.setdefault(ecosystem, set()).add(key[1])
        if key not in wanted:
            continue
        found = repo_version_range(vulnerability.get("vulnerable_version_range"))
        if found is None:
            continue
        ranges, listed, patched = packages.setdefault(key, ([], [], []))
        text = vulnerability.get("patched_versions")
        found_patched = _PATCHED_RE.findall(text) if isinstance(text, str) else []
        if isinstance(found, str):
            listed.append(found)
        else:
            ranges.append(_closed_at_patch(Range(found.introduced, found.fixed, found.last_affected, ecosystem),
                                           found_patched))
        patched.extend(found_patched)
    return packages, named


def _readable(advisory: object) -> tuple[dict[str, Any], str] | None:
    """(the advisory, its GHSA id) when `repo_advisory_entries` reads it: published, not
    withdrawn, with a GHSA id; None for any other."""
    if not isinstance(advisory, dict) or advisory.get("state") != "published" or advisory.get("withdrawn_at"):
        return None
    ghsa = advisory.get("ghsa_id")
    return (advisory, ghsa) if isinstance(ghsa, str) and _GHSA_RE.fullmatch(ghsa) else None


def release_line_record(advisory: object, repo: str, sources: Iterable[RepoSource]) -> str | None:
    """The CVE id of `advisory` when its CVE record could move a range: when the
    release-line reading (`_by_release_line`) starts one of a package's ranges at a line it
    infers, for a package that is the only one the advisory names in its ecosystem. None
    otherwise, and for an advisory with no CVE id. `scripts/refresh_bundled_advisories.py`
    reads NVD's record of the CVE only then, and passes what it states to
    `repo_advisory_entries` as `record`."""
    read = _readable(advisory)
    cve = read[0].get("cve_id") if read is not None else None
    if read is None or not isinstance(cve, str) or not _KEV_CVE_RE.fullmatch(cve):
        return None
    wanted = {(s.ecosystem, canonical_name(s.ecosystem, s.name)) for s in sources if s.repo == repo}
    packages, named = _repo_packages(read[0], wanted)
    for (ecosystem, _canonical), (ranges, _listed, _patched) in packages.items():
        unique = list(dict.fromkeys(ranges))
        if len(named.get(ecosystem, ())) == 1 and _by_release_line(unique) != unique:
            return cve
    return None


def repo_advisory_entries(
    advisory: object, repo: str, sources: Iterable[RepoSource], record: Mapping[str, Sequence[Range]] | None = None
) -> list[dict[str, Any]]:
    """Feed entries, one per package a reviewed row names, for one security advisory
    the GitHub repository `repo` ("owner/name") published, as GitHub's REST API returns it
    (`GET /repos/{owner}/{repo}/security-advisories`).

    The entry has the OSV entries' shape (`advisory_entries`): `id` the GHSA id and its
    CVE, when GitHub gives one, in `aliases`, as OSV files a GitHub advisory; `ranges`
    from each `vulnerable_version_range` (`repo_version_range`), a range with no end
    ended at its one patched release (`_closed_at_patch`), ranges that give one fixed
    release per release line read one per line (`_by_release_line`), and `fixed` from those and
    `patched_versions`; `severity`, `score` and `scored_by` as `_repo_severity`
    decides them; `modified` the advisory's `updated_at`; `url` its page; plus
    `source: "repo"` and `repo`. An advisory that is not published, is withdrawn or has
    no GHSA id gives none; so does a package no row of `sources` names for `repo`, and a
    package none of whose ranges can be read.

    `record`, by ecosystem, holds the ranges the advisory's CVE record states for the
    repository (`nvd_feed.repo_record_ranges`), which lower a start the release-line
    reading infers (`_by_release_line`'s `stated`). They are read for a package only when
    it is the one package the advisory names in its ecosystem: the record names the
    repository, not a package, so with two names it cannot say whose range it states.
    """
    read = _readable(advisory)
    if read is None:
        return []
    data, ghsa = read
    cve = data.get("cve_id")
    aliases = [cve] if isinstance(cve, str) and _KEV_CVE_RE.fullmatch(cve) else []
    wanted = {(s.ecosystem, canonical_name(s.ecosystem, s.name)): s.name for s in sources if s.repo == repo}
    severity, score, scored_by, label = _repo_severity(data)
    packages, named = _repo_packages(data, set(wanted))
    out: list[dict[str, Any]] = []
    for (ecosystem, canonical), (ranges, listed, patched) in packages.items():
        stated = (record or {}).get(ecosystem, ()) if len(named.get(ecosystem, ())) == 1 else ()
        unique = _by_release_line(list(dict.fromkeys(ranges)), stated)
        extra = sorted({v for v in listed if not any(row.admits(v) for row in unique)})
        fixed = list(dict.fromkeys([row.fixed for row in unique if row.fixed is not None] + patched))
        out.append({
            "id": ghsa,
            "aliases": aliases,
            "ecosystem": ecosystem,
            "name": wanted[(ecosystem, canonical)],
            "ranges": [_interval(row) for row in unique],
            "versions": extra,
            "fixed": fixed,
            "severity": severity,
            "score": score,
            "scored_by": scored_by,
            **({"rated": label} if scored_by == "github" else {}),
            "modified": str(data.get("updated_at") or data.get("published_at") or ""),
            "url": str(data.get("html_url") or f"https://github.com/{repo}/security/advisories/{ghsa}"),
            "source": REPO,
            "repo": repo,
        })
    return out


def without_twins(
    covered_rows: list[dict[str, Any]], rows: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], int]:
    """(the `rows` no entry of `covered_rows` already names, how many were dropped).

    A row is a twin when an entry for the same package names its id or one of its
    aliases, as its own id, an alias or a GitHub advisory its NVD record cites
    (`advisories`, `nvd_feed.cited_advisories`): a repository advisory that OSV has
    imported (under its GHSA id) or that NVD carries (under its CVE, or under a CVE
    another CNA filed for it, citing the advisory) is read from there.
    """
    named: set[tuple[str, str, str]] = set()
    for row in covered_rows:
        ecosystem, name = row.get("ecosystem"), row.get("name")
        if ecosystem not in ADVISORY_ECOSYSTEMS or not isinstance(name, str):
            continue
        key = canonical_name(ecosystem, name)
        for ident in (row.get("id"), *_strings(row.get("aliases")), *_strings(row.get("advisories"))):
            if isinstance(ident, str):
                named.add((ecosystem, key, ident))

    def twin(row: dict[str, Any]) -> bool:
        ecosystem, name = row.get("ecosystem"), row.get("name")
        if ecosystem not in ADVISORY_ECOSYSTEMS or not isinstance(name, str):
            return False
        key = canonical_name(ecosystem, name)
        return any((ecosystem, key, ident) in named
                   for ident in (row.get("id"), *_strings(row.get("aliases"))) if isinstance(ident, str))

    kept = [row for row in rows if not twin(row)]
    return kept, len(rows) - len(kept)


# ---- CISA's Known Exploited Vulnerabilities catalog ----------------------------------------------


class KevUpdateError(RuntimeError):
    """A read of CISA's catalog that failed; the copy scans read is kept."""


@dataclass(frozen=True)
class KevEntry:
    """One entry of CISA's catalog, as the slim copy keeps it."""

    cve: str
    vendor: str
    product: str
    added: str               # `dateAdded`, 2026-12-11
    due: str                 # `dueDate`, "" when the entry has none
    ransomware: str          # `knownRansomwareCampaignUse`: "Known" or "Unknown"
    ghsas: tuple[str, ...]   # the GHSA ids the entry's notes name


def _kev_key(ident: str) -> str:
    """An id as the catalog index holds it: a CVE in upper case, a GHSA id as
    GitHub writes it (`GHSA-` then lower case)."""
    text = ident.strip()
    if text[:5].upper() == "GHSA-":
        return "GHSA-" + text[5:].lower()
    return text.upper()


@dataclass(frozen=True)
class KevCatalog:
    """The catalog a scan reads: its version, when CISA released it and AAK read it,
    and its entries by CVE and GHSA id. Empty, with `problem` saying why, when no
    copy could be read."""

    catalog_version: str = ""
    date_released: str = ""
    read_at: str = ""
    origin: str = ""         # "cached", "bundled", or "" when none was read
    path: str = ""
    entries: int = 0
    by_id: dict[str, KevEntry] = field(default_factory=dict, compare=False, repr=False)
    problem: str = ""        # why no copy was read; "" when one was
    key: tuple[Any, ...] = ()  # what `load_feed` caches a feed against: the file read, its mtime and size

    def entry_for(self, ids: Iterable[str]) -> KevEntry | None:
        """The catalog entry for any of `ids`, the earliest added when several are."""
        found = [self.by_id[key] for key in {_kev_key(i) for i in ids if isinstance(i, str)} if key in self.by_id]
        return min(found, key=lambda row: (row.added, row.cve)) if found else None

    def mark(self, advisory: Advisory) -> Advisory:
        """The advisory with the catalog's dates when the catalog lists it; as it is
        otherwise, keeping any KEV dates its own entry carries (NVD's)."""
        row = self.entry_for(advisory.ids)
        if row is None:
            return advisory
        return replace(advisory, kev_added=row.added, kev_due=row.due or None, kev_ransomware=row.ransomware == "Known")

    def summary(self) -> str:
        """What a report says about the catalog: `2026.12.11, the bundled copy, released 2026-12-11`."""
        if self.problem:
            return f"not read ({self.problem})"
        released = f", released {self.date_released[:10]}" if self.date_released else ""
        return f"{self.catalog_version or 'unknown version'}, the {self.origin} copy{released}"


def _kev_ghsas(row: dict[str, Any]) -> tuple[str, ...]:
    """The GHSA ids of one catalog row: the slim copy's `ghsa` list, else the ones
    CISA's `notes` name."""
    listed = row.get("ghsa")
    if isinstance(listed, list):
        found = [v for v in listed if isinstance(v, str) and _GHSA_RE.fullmatch(v)]
    else:
        notes = row.get("notes")
        found = _GHSA_RE.findall(notes) if isinstance(notes, str) else []
    return tuple(sorted({_kev_key(v) for v in found}))


def _kev_rows(data: dict[str, Any]) -> list[KevEntry]:
    rows: list[KevEntry] = []
    for raw in _dicts(data.get("vulnerabilities")):
        cve, added = raw.get("cveID"), raw.get("dateAdded")
        if not (isinstance(cve, str) and _KEV_CVE_RE.fullmatch(cve.strip().upper()) and _kev_date(added)):
            continue  # an entry without an id or a date names nothing a finding can say
        due = _kev_date(raw.get("dueDate")) or ""
        rows.append(KevEntry(
            cve=cve.strip().upper(),
            vendor=str(raw.get("vendorProject") or "").strip(),
            product=str(raw.get("product") or "").strip(),
            added=str(added),
            due=due,
            ransomware=str(raw.get("knownRansomwareCampaignUse") or "").strip(),
            ghsas=_kev_ghsas(raw),
        ))
    return rows


def parse_kev(data: object, origin: str, path: Path) -> KevCatalog:
    """A catalog from CISA's JSON or the slim copy `slim_kev` writes (the same keys,
    fewer of them); FeedError when it is not one. An entry with no CVE id or no
    `dateAdded` is skipped, so one bad entry costs only itself."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise FeedError("not a KEV catalog: no `vulnerabilities` list")
    version = data.get("catalogVersion")
    if not isinstance(version, str) or not version.strip():
        raise FeedError("not a KEV catalog: no `catalogVersion`")
    by_id: dict[str, KevEntry] = {}
    rows = _kev_rows(data)
    for row in rows:
        for key in (row.cve, *row.ghsas):
            held = by_id.get(key)
            if held is None or (row.added, row.cve) < (held.added, held.cve):
                by_id[key] = row
    return KevCatalog(
        catalog_version=version.strip(),
        date_released=str(data.get("dateReleased") or ""),
        read_at=str(data.get("read_at") or ""),
        origin=origin,
        path=str(path),
        entries=len(rows),
        by_id=by_id,
    )


def slim_kev(data: object, read_at: str) -> dict[str, Any]:
    """The slim copy of CISA's catalog that kev.json holds: `catalogVersion`,
    `dateReleased`, `read_at`, and per entry `cveID`, `vendorProject`, `product`,
    `dateAdded`, `dueDate`, `knownRansomwareCampaignUse` and `ghsa` (the GHSA ids
    its notes name), sorted by CVE id so a refresh reads as a diff.

    Raises:
        FeedError: `data` is not a catalog (`parse_kev`).
    """
    parse_kev(data, "cached", Path(KEV_FILE_NAME))
    assert isinstance(data, dict)
    rows = sorted(_kev_rows(data), key=lambda row: (row.cve, row.added))
    return {
        "catalogVersion": str(data["catalogVersion"]).strip(),
        "dateReleased": str(data.get("dateReleased") or ""),
        "read_at": read_at,
        "source": KEV_URL,
        "count": len(rows),
        "vulnerabilities": [{
            "cveID": row.cve, "vendorProject": row.vendor, "product": row.product, "dateAdded": row.added,
            "dueDate": row.due, "knownRansomwareCampaignUse": row.ransomware, "ghsa": list(row.ghsas),
        } for row in rows],
    }


def render_kev(document: dict[str, Any]) -> bytes:
    """kev.json's bytes: a top-level key a line and one catalog entry a line."""
    lines = ["{"]
    items = list(document.items())
    for index, (key, value) in enumerate(items):
        comma = "," if index < len(items) - 1 else ""
        if isinstance(value, list) and value:
            lines.append(f"  {json.dumps(key)}: [")
            lines.extend(f"    {json.dumps(item, ensure_ascii=False)}{',' if i < len(value) - 1 else ''}"
                         for i, item in enumerate(value))
            lines.append(f"  ]{comma}")
        else:
            lines.append(f"  {json.dumps(key)}: {json.dumps(value, ensure_ascii=False)}{comma}")
    lines.append("}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def kev_cache_path() -> Path:
    """Where `aak update` keeps the catalog, beside the advisory feed in `paths.aak_home()`."""
    return aak_home() / KEV_FILE_NAME


def _read_capped(path: Path, cap: int) -> bytes:
    """A regular file of at most `cap` bytes, read once; ValueError for a larger one."""
    with path.open("rb") as handle:
        body = handle.read(cap + 1)
    if len(body) > cap:
        raise ValueError(f"{path.name} is larger than {cap:,} bytes")
    return body


_LOADED_KEV: dict[tuple[str, int, int], KevCatalog] = {}


def _load_kev(path: Path, origin: str) -> KevCatalog:
    st = path.stat()
    key = (str(path), st.st_mtime_ns, st.st_size)
    cached = _LOADED_KEV.get(key)
    if cached is not None:
        return cached
    catalog = replace(parse_kev(json.loads(_read_capped(path, KEV_MAX_BYTES)), origin, path), key=(origin, *key))
    if len(_LOADED_KEV) >= 2:
        _LOADED_KEV.clear()
    _LOADED_KEV[key] = catalog
    return catalog


def load_kev() -> KevCatalog:
    """The cached catalog when it exists and parses, else the bundled one; an empty
    catalog naming the problem when neither can be read. Never touches the network."""
    cached = kev_cache_path()
    if cached.is_file():
        try:
            return _load_kev(cached, "cached")
        except (OSError, ValueError, RecursionError):
            pass
    try:
        return _load_kev(BUNDLED_KEV, "bundled")
    except FileNotFoundError:
        problem = f"{BUNDLED_KEV.name} is missing from the installed package and no cached copy parses"
    except (OSError, ValueError, RecursionError) as exc:
        problem = f"{BUNDLED_KEV.name} does not parse ({type(exc).__name__}: {exc}) and no cached copy does"
    return KevCatalog(problem=problem, key=("missing", problem))


def _default_kev_opener() -> Callable[..., Any]:
    """`urllib.request.urlopen`, looked up at call time (the tests replace it)."""
    import urllib.request

    return urllib.request.urlopen


def fetch_kev(opener: Callable[..., Any] | None = None, timeout: float = KEV_TIMEOUT,
              now: datetime | None = None) -> dict[str, Any]:
    """CISA's catalog, read with one GET of `KEV_URL`, as the slim copy `slim_kev`
    writes. Network; called by `aak update` and scripts/refresh_bundled_kev.py, never
    by a scan.

    Raises:
        KevUpdateError: The request failed, the answer was over `KEV_MAX_BYTES`, or it
            is not a catalog.
    """
    import urllib.error
    import urllib.request

    from agent_audit_kit import __version__

    open_url = opener or _default_kev_opener()
    request = urllib.request.Request(KEV_URL, headers={"User-Agent": f"agent-audit-kit/{__version__}",
                                                       "Accept": "application/json"})
    try:
        with open_url(request, timeout=timeout) as response:
            body = response.read(KEV_MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise KevUpdateError(f"{KEV_URL} answered HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise KevUpdateError(f"{type(exc).__name__}: {exc}") from exc
    if len(body) > KEV_MAX_BYTES:
        raise KevUpdateError(f"the catalog is larger than {KEV_MAX_BYTES:,} bytes")
    try:
        data = json.loads(body)
        return slim_kev(data, (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, RecursionError) as exc:
        raise KevUpdateError(f"the answer is not CISA's catalog ({type(exc).__name__}: {exc})") from exc


def write_kev(document: dict[str, Any], target: Path | None = None) -> KevCatalog:
    """Write the slim catalog atomically to `target` (`kev_cache_path()`); the old
    file stays on any failure. Returns the catalog as a scan reads it.

    Raises:
        OSError: The file could not be written.
        FeedError: The document would not parse as a catalog (nothing is written).
    """
    body = render_kev(document)
    target = target or kev_cache_path()
    parse_kev(json.loads(body), "cached", target)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".kev-", suffix=".json", dir=target.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(body)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, target)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return parse_kev(json.loads(body), "cached", target)


def _window_text(window: object) -> str:
    """`2026-07-02 to 2026-10-30` for a stored NVD window, "" for none."""
    if not isinstance(window, dict):
        return ""
    start, end = window.get("start"), window.get("end")
    return f"{start[:10]} to {end[:10]}" if isinstance(start, str) and isinstance(end, str) else ""


@dataclass(frozen=True)
class AdvisoryFeed:
    """A loaded advisory feed: where it came from, and its entries by package.

    As `malicious_feed.Feed` does, the index holds each entry as parsed and
    builds a package's advisories the first time the package is looked up.
    """

    generated_at: str
    source: str
    origin: str          # "cached" or "bundled"
    path: Path
    severity_floor: str  # "" for every record, "HIGH" when a large feed was cut
    raw: dict[str, dict[str, list[dict[str, Any]]]] = field(default_factory=dict)
    nvd_window: str = ""  # "2026-07-02 to 2026-10-30" when the NVD entries were read for a window
    launch: tuple[LaunchAdvisory, ...] = ()
    bundled_lists: tuple[str, ...] = ()  # lists a cached feed predates, read from the bundled one
    kev: KevCatalog = field(default_factory=KevCatalog)  # CISA's catalog, read beside the feed
    _built: dict[tuple[str, str], tuple[Advisory, ...]] = field(default_factory=dict, compare=False, repr=False)

    def names(self, ecosystem: str) -> AbstractSet[str]:
        """The canonical package names the feed has advisories for on one registry."""
        return self.raw.get(ecosystem, {}).keys()

    def advisories(self, ecosystem: str, name: str) -> tuple[Advisory, ...]:
        """Every advisory for one package (any spelling of its name), one per flaw."""
        key = (ecosystem, canonical_name(ecosystem, name))
        built = self._built.get(key)
        if built is None:
            grouped = _grouped([_advisory(ecosystem, raw) for raw in self.raw.get(ecosystem, {}).get(key[1], ())])
            built = tuple(self.kev.mark(row) for row in grouped)
            self._built[key] = built
        return built

    def match(self, ecosystem: str, name: str, version: str) -> list[Advisory]:
        """The advisories that list `version` of `name` as affected."""
        return [row for row in self.advisories(ecosystem, name) if row.matches(version)]

    def summary(self) -> dict[str, str]:
        """What a report says about the feed a scan read."""
        out = {"generatedAt": self.generated_at, "source": self.source, "origin": self.origin}
        if self.severity_floor:
            out["severityFloor"] = self.severity_floor
        if self.nvd_window:
            out["nvdWindow"] = self.nvd_window
        if self.bundled_lists:
            out["bundledLists"] = ", ".join(self.bundled_lists)
        if self.kev.catalog_version or self.kev.problem:
            out["kevCatalog"] = self.kev.summary()
        return out


def parse_feed(data: object, origin: str, path: Path, fallback: dict[str, Any] | None = None,
               kev: KevCatalog | None = None) -> AdvisoryFeed:
    """A feed from its parsed JSON; FeedError when it is not one.

    A document lists converted `entries` (the cached form) or OSV `records` as
    OSV returned them (the bundled form), and in either form may list `nvd`
    entries, which are read unless an OSV entry already covers their CVE,
    `launch` entries, and `repo_advisories`, the advisories projects published on
    their own repositories (`repo_advisory_entries`), each read unless an OSV or NVD
    entry for the same package names its GHSA id or its CVE (`without_twins`). An
    entry for a registry the feed does not cover, or without an id or a name, is
    skipped, so one bad entry costs only itself. A list the document has no key for
    is read from `fallback` (the bundled feed, for a cached one written before AAK
    read that list, and for every one `aak update` writes, which carries no
    `repo_advisories`: that list is read only when the bundled file is built). `kev`, the catalog `load_kev`
    read, marks the advisories it lists (see the module's "Known exploited"); a
    feed parsed without one marks none but the NVD entries that carry NVD's dates.
    """
    if not isinstance(data, dict):
        raise FeedError("not an advisory feed")
    catalog = kev if kev is not None else KevCatalog()
    borrowed: list[str] = []
    if fallback is not None:
        for key in BORROWED_LISTS:
            if key not in data and isinstance(fallback.get(key), list):
                data = {**data, key: fallback[key]}
                borrowed.append(key)
    if isinstance(data.get("entries"), list):
        rows = [row for row in data["entries"] if isinstance(row, dict)]
    elif isinstance(data.get("records"), list):
        rows = [row for record in data["records"] for e in ADVISORY_ECOSYSTEMS for row in advisory_entries(record, e)]
    else:
        raise FeedError("no `entries` or `records` list")
    nvd = data.get("nvd")
    rows += without_osv_twins(rows, _dicts(nvd))[0]
    rows += without_twins(rows, [row for row in _dicts(data.get("repo_advisories")) if row.get("source") == REPO])[0]
    index: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for raw in rows:
        ecosystem, name = raw.get("ecosystem"), raw.get("name")
        if ecosystem not in ADVISORY_ECOSYSTEMS or not isinstance(name, str) or not name.strip():
            continue
        if not isinstance(raw.get("id"), str) or not raw["id"]:
            continue
        index.setdefault(ecosystem, {}).setdefault(canonical_name(ecosystem, name), []).append(raw)
    floor = data.get("severity_floor")
    return AdvisoryFeed(
        generated_at=str(data.get("generated_at") or ""),
        source=str(data.get("source") or ""),
        origin=origin,
        path=path,
        severity_floor=floor if floor in SEVERITIES else "",
        raw=index,
        nvd_window=_window_text(data.get("nvd_window")),
        launch=tuple(row for row in (_launch_advisory(raw, catalog) for raw in _dicts(data.get("launch")))
                     if row is not None),
        bundled_lists=tuple(borrowed),
        kev=catalog,
    )


_LOADED: dict[tuple[Any, ...], AdvisoryFeed] = {}


def _load(path: Path, origin: str, kev: KevCatalog) -> AdvisoryFeed:
    st = path.stat()
    key = (str(path), st.st_mtime_ns, st.st_size, kev.key)
    cached = _LOADED.get(key)
    if cached is not None:
        return cached
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    fallback = None
    if origin == "cached" and isinstance(data, dict) and not all(key in data for key in BORROWED_LISTS):
        bundled = json.loads(BUNDLED_FEED.read_text(encoding="utf-8"))
        fallback = bundled if isinstance(bundled, dict) else None
    feed = parse_feed(data, origin, path, fallback, kev)
    if len(_LOADED) >= 2:
        _LOADED.clear()
    _LOADED[key] = feed
    return feed


def load_feed() -> AdvisoryFeed:
    """The cached feed when it exists and parses, else the bundled one, with the KEV
    catalog `load_kev` reads beside it.

    Never touches the network. Each file is parsed once per process for as long
    as it and the catalog are unchanged.
    """
    kev = load_kev()
    cached = cache_path()
    if cached.is_file():
        try:
            return _load(cached, "cached", kev)
        except (OSError, ValueError):
            pass
    return _load(BUNDLED_FEED, "bundled", kev)


def feed_summary() -> dict[str, str]:
    """`AdvisoryFeed.summary()` for the feed a scan reads (see `load_feed`)."""
    return load_feed().summary()


# ---- rebuilding the cached feed (`aak update`) -------------------------------------------------


@dataclass(frozen=True)
class Written:
    """What a rebuild wrote."""

    path: Path
    generated_at: str
    counts: dict[str, int]   # OSV entries per registry
    packages: int            # packages with an OSV entry
    size: int                # bytes written
    full_size: int           # bytes before a cut to HIGH and CRITICAL; == size when none
    severity_floor: str
    nvd: int = 0             # NVD entries written
    nvd_twins: int = 0       # NVD entries dropped because OSV already names their CVE
    launch: int = 0          # launch entries written


@dataclass(frozen=True)
class Built:
    """A feed document `Collector.build` assembled, and the bytes it renders to."""

    document: dict[str, Any]
    body: bytes
    full_size: int  # bytes before a cut to HIGH and CRITICAL; == len(body) when none
    nvd_twins: int  # NVD entries dropped because OSV already names their CVE


@dataclass(frozen=True)
class Kept:
    """What `Collector.keep_cached_nvd` carried over: per list, how many entries
    and from which file ("cached", "bundled", or "" when neither lists any)."""

    nvd: int
    nvd_origin: str
    launch: int
    launch_origin: str


class Collector:
    """Gathers advisory entries as `malicious_feed.refresh` reads the exports.

    `add` is the `on_record` hook; `add_nvd` (or `keep_cached_nvd`, when NVD could
    not be read) sets the NVD half; `write` turns what was gathered into the
    cached feed, once the downloads have all been read.
    """

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []
        self.nvd: list[dict[str, Any]] = []
        self.launch: list[dict[str, Any]] = []
        self.nvd_window: dict[str, Any] | None = None
        self.nvd_note = ""  # where the NVD half came from, as the feed's `source` says it
        self.read: tuple[str, ...] = ADVISORY_ECOSYSTEMS  # the registries whose exports were read
        self.kept_bundled: tuple[str, ...] = ()  # registries whose entries came from the bundled file
        #: CISA's catalog this rebuild read (or kept): named in the feed's `kev_catalog`, and its
        #: entries kept through a cut to HIGH and CRITICAL. None records nothing.
        self.kev: KevCatalog | None = None
        #: The `repo_advisories` list, which only the bundled file's build sets
        #: (`scripts/refresh_bundled_advisories.py`). None writes no key, so a feed `aak
        #: update` writes reads the bundled list (`parse_feed`'s `fallback`).
        self.repo: list[dict[str, Any]] | None = None

    def kev_listed(self, entry: dict[str, Any]) -> bool:
        """Does `kev`, or the entry's own NVD dates, mark the entry as known exploited?"""
        if _kev_date(entry.get("kev_added")):
            return True
        ids = [entry.get("id"), *_strings(entry.get("aliases"))]
        return self.kev is not None and self.kev.entry_for(i for i in ids if isinstance(i, str)) is not None

    def add(self, ecosystem: str, record: dict[str, Any]) -> None:
        self.entries.extend(advisory_entries(record, ecosystem))

    def osv_ids(self) -> frozenset[str]:
        """Every id and alias of the OSV entries gathered so far: the CVEs NVD's
        registry lookup (`nvd_feed.fetch(known=...)`) need not ask about."""
        return frozenset(ident for row in self.entries for ident in (row.get("id"), *_strings(row.get("aliases")))
                         if isinstance(ident, str))

    def keep_bundled_entries(self, not_read: Iterable[str]) -> int:
        """Carry the bundled file's OSV entries for registries this rebuild did not
        download (`aak update --ecosystems`), so leaving a registry out never leaves a
        scan knowing less about it than the bundled copy did. Returns how many."""
        chosen = frozenset(not_read)
        left_out = tuple(e for e in ADVISORY_ECOSYSTEMS if e in chosen)
        self.read = tuple(e for e in ADVISORY_ECOSYSTEMS if e not in chosen)
        self.kept_bundled = left_out
        if not left_out:
            return 0
        try:
            data = json.loads(BUNDLED_FEED.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return 0
        if not isinstance(data, dict):
            return 0
        if isinstance(data.get("entries"), list):
            rows = _dicts(data["entries"])
        else:
            rows = [row for record in _dicts(data.get("records")) for e in left_out
                    for row in advisory_entries(record, e)]
        kept = [row for row in rows if row.get("ecosystem") in chosen and isinstance(row.get("name"), str)
                and isinstance(row.get("id"), str) and row.get("source") != "nvd"]
        self.entries.extend(kept)
        return len(kept)

    def add_nvd(self, entries: list[dict[str, Any]], window: dict[str, Any] | None) -> None:
        """The NVD half of this rebuild: entries `nvd_feed.fetch` read for `window`,
        a launch entry (one with `match`) to the `launch` list."""
        self.nvd = [entry for entry in entries if isinstance(entry, dict) and "match" not in entry]
        self.launch = [entry for entry in entries if isinstance(entry, dict) and "match" in entry]
        self.nvd_window = dict(window) if isinstance(window, dict) else None
        span = _window_text(self.nvd_window)
        self.nvd_note = "NVD's records of CNA version data" + (f" modified {span}" if span else "")

    def keep_cached_nvd(self) -> Kept:
        """Carry the NVD entries scans read now into this rebuild, so an NVD read that
        failed or was skipped discards nothing. Each list, `nvd` and `launch`, comes
        from the cached feed when it lists it (`nvd` with its window), else from the
        bundled one, as a scan reads them (`parse_feed`'s `fallback`)."""
        documents: list[tuple[str, dict[str, Any]]] = []
        for origin, path in (("cached", cache_path()), ("bundled", BUNDLED_FEED)):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict):
                documents.append((origin, data))
        nvd_origin = next((origin for origin, data in documents if isinstance(data.get("nvd"), list)), "")
        launch_origin = next((origin for origin, data in documents if isinstance(data.get("launch"), list)), "")
        source = dict(documents)
        self.nvd = _dicts(source[nvd_origin]["nvd"]) if nvd_origin else []
        self.launch = _dicts(source[launch_origin]["launch"]) if launch_origin else []
        window = source[nvd_origin].get("nvd_window") if nvd_origin else None
        self.nvd_window = window if isinstance(window, dict) else None
        span = _window_text(self.nvd_window)
        if nvd_origin == "cached":
            self.nvd_note = ("NVD's records of CNA version data" + (f" modified {span}" if span else "")
                             + ", kept from the previous update")
        elif nvd_origin == "bundled" or launch_origin == "bundled":
            self.nvd_note = "the NVD CNA entries bundled with agent-audit-kit, kept as no NVD read replaced them"
        else:
            self.nvd_note = ""
        return Kept(len(self.nvd), nvd_origin, len(self.launch), launch_origin)

    def build(
        self,
        now: datetime | None = None,
        limit: int = MAX_FEED_BYTES,
        *,
        source: str | None = None,
        extra: dict[str, Any] | None = None,
        render: Callable[[dict[str, Any]], bytes] | None = None,
    ) -> Built:
        """The feed document for what was gathered, and its bytes, without writing it.

        Args:
            now: The time recorded as `generated_at` (tests pin it).
            limit: The size above which only HIGH and CRITICAL records are kept.
            source: The `source` text; by default the cached feed's, naming the OSV
                exports and the NVD half.
            extra: Keys written after `source` (the bundled file's `bundled_lane`).
            render: Turns the document into the bytes measured against `limit` and
                written; compact JSON by default.

        Raises:
            FeedError: The bytes would not parse as a feed (nothing is written).
        """
        render = render or _compact

        def order(e: dict[str, Any]) -> tuple[str, str, str]:
            return e["ecosystem"], canonical_name(e["ecosystem"], e["name"]), e["id"]

        entries = sorted(self.entries, key=order)
        nvd, twins = without_osv_twins(entries, [e for e in self.nvd if e.get("ecosystem") in ADVISORY_ECOSYSTEMS
                                                 and isinstance(e.get("name"), str) and isinstance(e.get("id"), str)])
        nvd.sort(key=order)
        launch = sorted((e for e in self.launch if e.get("ecosystem") == LAUNCH and isinstance(e.get("name"), str)
                         and isinstance(e.get("id"), str) and isinstance(e.get("match"), dict)), key=order)
        repo: list[dict[str, Any]] | None = None
        if self.repo is not None:
            repo = without_twins(entries + nvd, [e for e in self.repo if e.get("source") == REPO
                                                 and e.get("ecosystem") in ADVISORY_ECOSYSTEMS
                                                 and isinstance(e.get("name"), str)
                                                 and isinstance(e.get("id"), str)])[0]
            repo.sort(key=order)
        generated = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        if source is None:
            source = ("OSV advisory records, every one but MAL- and withdrawn ones ("
                      + ", ".join(OSV_EXPORT.format(ecosystem=e) for e in self.read) + ")")
            if self.kept_bundled:
                source += f"; for {', '.join(self.kept_bundled)}, the entries bundled with agent-audit-kit"
            if self.nvd_note:
                source += f"; {self.nvd_note}, where OSV has no record of the CVE"
        catalog = ({"catalogVersion": self.kev.catalog_version, "dateReleased": self.kev.date_released}
                   if self.kev is not None and self.kev.catalog_version else None)
        document: dict[str, Any] = {"generated_at": generated, "source": source, **(extra or {}),
                                    **({"kev_catalog": catalog} if catalog else {}),
                                    "severity_floor": "", "entries": entries, "nvd": nvd, "launch": launch,
                                    **({"repo_advisories": repo} if repo is not None else {}),
                                    "nvd_window": self.nvd_window}
        body = render(document)
        full_size = len(body)
        if full_size > limit:
            def kept_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
                return [e for e in rows if e.get("severity") in ("HIGH", "CRITICAL") or self.kev_listed(e)]

            document.update(severity_floor="HIGH", entries=kept_rows(entries), nvd=kept_rows(nvd),
                            launch=kept_rows(launch), **({"repo_advisories": kept_rows(repo)} if repo is not None else {}),
                            source=source + f"; HIGH and CRITICAL only, and any CISA lists as known exploited, "
                                            f"the full feed being {full_size:,} bytes")
            body = render(document)
        parse_feed(json.loads(body), "cached", cache_path())  # refuse to write what a scan could not read
        return Built(document, body, full_size, twins)

    def write(self, now: datetime | None = None, limit: int = MAX_FEED_BYTES) -> Written:
        """Write the cached feed atomically; the old one stays on any failure.

        Args:
            now: The time recorded as `generated_at` (tests pin it).
            limit: The size above which only HIGH and CRITICAL records are kept.

        Raises:
            OSError: The file could not be written; nothing was replaced.
        """
        built = self.build(now, limit)
        document, body = built.document, built.body
        target = cache_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=".advisories-", suffix=".json", dir=target.parent)
        temporary = Path(name)
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(body)
                out.flush()
                os.fsync(out.fileno())
            os.replace(temporary, target)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
        kept_entries = document["entries"]
        counts = {e: sum(1 for row in kept_entries if row["ecosystem"] == e) for e in ADVISORY_ECOSYSTEMS}
        packages = len({(row["ecosystem"], canonical_name(row["ecosystem"], row["name"])) for row in kept_entries})
        return Written(target, document["generated_at"], counts, packages, len(body), built.full_size,
                       document["severity_floor"], nvd=len(document["nvd"]), nvd_twins=built.nvd_twins,
                       launch=len(document["launch"]))


def _compact(document: dict[str, Any]) -> bytes:
    """A feed document as the cached file stores it: compact UTF-8 JSON."""
    return json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


__all__ = [
    "ADVISORY_ECOSYSTEMS",
    "Advisory",
    "AdvisoryFeed",
    "BUNDLED_FEED",
    "Built",
    "Collector",
    "Kept",
    "LAUNCH",
    "LaunchAdvisory",
    "MAX_FEED_BYTES",
    "REPO",
    "REPO_SOURCES",
    "RepoSource",
    "Written",
    "advisory_entries",
    "bucket",
    "cache_path",
    "cvss3_base_score",
    "feed_summary",
    "intervals",
    "load_feed",
    "load_repo_sources",
    "parse_feed",
    "record_severity",
    "release_line_record",
    "repo_advisory_entries",
    "repo_version_range",
    "without_osv_twins",
    "without_twins",
]
