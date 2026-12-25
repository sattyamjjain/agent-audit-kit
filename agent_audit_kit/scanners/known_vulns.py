"""AAK-KNOWN-VULN-001 and -003: packages a published advisory lists as affected.

Four critical advisories published on 26 and 27 Oct 2026, for packages agent and
MCP hosts install (vLLM, MLflow, the OpenHands SDK and NVIDIA's NeMo Agent
Toolkit), passed every rule on 0.6.28: AAK knew a vulnerable release only
through a hand-written pin. This module checks every release a scan already
resolves against the offline advisory feed (`agent_audit_kit.advisory_feed`),
OSV's advisory records for PyPI, npm, Go, crates.io, Maven, NuGet, RubyGems, Packagist
and Swift, which `aak update` keeps from the exports it downloads. A scan never touches the network; without `aak update`
the feed is the copy bundled with the release, kept to the agent and MCP lane
(`advisory_feed`, "The bundled file").

What it reads (outside `SKIP_DIRS`, anywhere under the root), as
AAK-MALICIOUS-RELEASE-001 reads it:

* A lockfile's resolved versions: uv.lock, poetry.lock, Pipfile.lock,
  package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock (v1), Cargo.lock
  and go.mod, through the pin table's lockfile reader. A Cargo.lock block counts
  only with a `source` line: the root crate, path dependencies and workspace members
  have none and are the project's own code. A go.mod counts every `require`, direct
  or `// indirect`, as its `replace` lines leave it, and go.sum is not read: it lists
  modules outside the build list. A lockfile is read for its first
  `MAX_RELEASES_PER_PACKAGE` distinct releases of a package, which bounds the
  work a crafted lockfile can ask for.
* The Maven and NuGet files `_ecosystem_deps` reads, through the same path as a
  lockfile: gradle.lockfile and packages.lock.json "resolve" a release; pom.xml,
  build.gradle(.kts), libs.versions.toml, .csproj, Directory.Packages.props and
  packages.config "require" the exact version they write, which conflict resolution
  may raise, as a go.mod `require` may. A range or dynamic version there is not judged.
* The RubyGems, Packagist and Swift lockfiles `_ecosystem_deps` reads, which "resolve"
  a release: Gemfile.lock (a `GEM` section's specs), composer.lock and
  Package.resolved (a pin to a branch or a revision has no version and is not judged).
* A declaration in requirements*.txt, pyproject.toml, Pipfile, package.json
  (not its `scripts`) or an MCP config's launches, every client's dialect
  included: each client's own file at the root, and a Gemini CLI extension, an
  MCPB manifest or bundle or an MCP Registry `server.json` at any depth, read
  through `_mcp_dialects` as AAK-MALICIOUS-RELEASE-001 reads them (a Registry
  NuGet package is the `dnx` launch a client builds from it). One that pins one release
  is judged as an install of it. A range is reported at the advisory's
  severity only when every release it admits is affected (`<0.32`); one that
  admits affected and unaffected releases (`vllm>=0.30`) is reported once, at
  INFO, naming the advisories, and not at all when a lockfile in the same
  directory resolves the package, since the lockfile says what is installed.
  Ranges are read on release triples, as the pin table reads them. A
  declaration without a version is not judged, except an MCP config's launch.
* An installed `<name>-<version>.dist-info` directory in a site-packages or
  dist-packages directory the `_site_packages` walk reaches.
* With `include_user_config` (`aak scan --include-user-config`), what the
  launchers keep on this host (`_launcher_caches`): the packages in npm's npx
  cache and the dist-info directories of uv's tool environments. A cached
  release an advisory lists is an installed one, reported at the advisory's
  severity with the cache path.

AAK-KNOWN-VULN-003 is the launch the pins cannot judge. DBHub (`@bytebase/dbhub`),
a database MCP server, is started straight from an MCP config as
`npx -y @bytebase/dbhub`, and below 0.22.6 MySQL comment syntax slipped past its
read-only SQL validation (GHSA-j656-3hf2-fvjc, 2 Nov 2026). Such a launch names
no release, so -001 had nothing to judge: it runs whatever npx resolves or finds
in its cache. -003 reports a registry launch (not a git URL or a path) that
pins no release, with no version, a tag (`@latest`) or a range, once per launch,
naming every advisory of the package whose affected releases it admits, read as
AAK-MALICIOUS-RELEASE-002 reads a launch. An advisory counts at its own severity
when every release the launch can fetch is affected (the advisory names no end,
or a range admits only affected releases), and at MEDIUM otherwise, LOW for an
advisory rated LOW: the release that runs is the one the launcher picks, which
the config does not say. A launch
pinned to one release stays -001's. A `dnx` launch of a NuGet package is read
the same way: `Pkg@1.2.3`, `--version 1.2.3` or `[1.2.3]` pins one release, and
a NuGet range or floating version (`1.*`, `[1.0,2.0)`) is not read, so it counts
as able to fetch any release.

A release matches as its registry orders versions (`malicious_feed.Range`):
PEP 440 for PyPI, so MLflow's `>=3.12.0rc0, <3.17.0` takes 3.12.0rc0 and
3.17.0rc1 and leaves 3.17.0, semver for npm, Go, crates.io and Swift, and Maven's,
NuGet's, RubyGems' and Composer's own orders for theirs (`agent_audit_kit.versioning`),
so Log4Shell's range from 2.0-beta9 takes 2.0-rc1, a NuGet 3.8.0.7 sits above 3.8.0,
omniauth's from 2.0.0.pre.rc1 takes 2.0.0.rc1 and a Composer 2.7.1-pl sits above 2.7.1.
A finding names the advisory,
its CVE ids, the release and the fix, and carries the advisory's severity (the
highest of them, for a finding naming several, below):
CRITICAL from CVSS 9.0, HIGH from 7.0, MEDIUM from 4.0, LOW below that or when
GitHub or NVD rates it LOW (`advisory_feed.Advisory.level`; through 0.7.16 the
feed's MEDIUM floor reported those at MEDIUM), MEDIUM for an advisory with no
score or rating, INFO for a range. An advisory CISA's Known
Exploited Vulnerabilities catalog lists (`advisory_feed`, "Known exploited") is
CRITICAL whatever its score, and its label names the day CISA added it and the
due date. On 0.7.3 a vite 8.3.6 lockfile gave no vite finding, offline or after
`aak update`, though CISA had listed Vite's CVE-2026-140097 on 11 Dec 2026. A
level that says the release is uncertain is kept and names KEV too: INFO for a
range that admits affected and unaffected releases, -003's MEDIUM for a launch
that may fetch a fixed one. When no copy of the catalog can be read, the scan
files one INFO note (`_helpers.refuse`, AAK-INTERNAL-SCANNER-FAIL) and reports
every advisory at its own severity. Where
a uv.lock or poetry.lock shows a package pinning that release exactly, the finding says
the fix needs an override, or, for the project's own pin, says to raise it. A fix
on a date line npm has deprecated says so, for the packages the reviewed list
`data/date_line_packages.json` names.

One finding per release and place, naming every advisory that lists it
------------------------------------------------------------------------
Through 0.7.16 the rule filed one finding per file, package and advisory, at the
first entry resolving an affected release, so one locked release with many
advisories printed one block each: on 16 MCP server repositories scanned on 25 Dec
2026, one uv.lock entry gave 21 findings and the entry beside it 20 more, all for
one dependency, and a pnpm-lock.yaml entry gave eight. A finding now stands for one
release of one package in one place: each affected release a lockfile resolves (at
its first entry, so a lockfile holding two releases gets two findings, where the
second used to be a "1 more affected release" note on each advisory's finding), a
declaration, an installed dist-info, a cached copy, and for -003 a launch. It
names every advisory that lists the release, CVE and GHSA ids and CISA's KEV dates
included, with each one's fix, carries the highest severity among them, and ends
with the lowest release at or above every fix that no advisory in the feed lists,
or says no single release fixes them all and which advisory names no fix
(`_fix_all`). A finding naming one advisory reads as it always did.

Where a version-pin rule reports an advisory's CVEs on the same line of the same
file (the declaration or lockfile entry both point at) at or above the level the
finding carries for it, that finding stands and the advisory leaves this one,
which is dropped once it names none (`engine._drop_known_vulns_a_rule_reports`): 82
of the 134 pin-table rows name a CVE OSV also lists for the package. The
comparison needs the assembled finding list, so it runs in the engine. It reads the
advisories off the finding's `FeedGroup` (`feed_group`), which knows how to write
the finding again without the advisories a pin reports, and, for a finding with no
group (one rebuilt by `dataclasses.replace`), the ids back from its evidence
(`evidence_cves`), which every advisory's label names.
"""

from __future__ import annotations

import dataclasses
import functools
import re
from pathlib import Path
from typing import Any, Callable

from agent_audit_kit import surfaces
from agent_audit_kit import advisory_feed
from agent_audit_kit.advisory_feed import Advisory, AdvisoryFeed, load_feed
from agent_audit_kit.malicious_feed import canonical_name, version_order
from agent_audit_kit.models import Finding, Severity

from ._dependency_pins import read_text
from ._helpers import MCP_SERVER_KEYS, loads_json, make_finding, refuse, shown_path
from ._launcher_caches import npx_cached, resolved, uv_cached
from ._launchers import is_registry_spec, launch_head
from ._ecosystem_deps import entries, read_limit, verb
from ._manifest_deps import Declaration
from ._site_packages import site_entries, site_package_dirs
from ._versions import TOP, ZERO, Spans, intersect, interval_spans, parse_range
from ._mcp_dialects import load as load_mcp_config
from .malicious_releases import (
    _REGISTRY,
    _declared,
    _dialect_declared,
    _version_line,
    dependency_kind,
    exact_pin,
    unpinned_state,
)
from .malicious_releases import _files as _release_files
from .mcp_cve_pins_2026_07 import go_mod_incomplete_note

RULE = "AAK-KNOWN-VULN-001"
RULE_LAUNCH = "AAK-KNOWN-VULN-003"
_EVERY_RELEASE: Spans = ((ZERO, TOP),)
#: How many distinct releases of one package a lockfile is read for. An npm
#: lockfile nests a few copies of a package at most; 64 bounds a crafted one.
MAX_RELEASES_PER_PACKAGE = 64
#: How many advisories an INFO finding names before "and N more".
_NAMED = 5
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
# An advisory's label (`advisory_feed.Advisory.label`) whose id is a GHSA id: the id in
# group 1 and what its parentheses hold in group 2, which names its CVE when it has one.
_GHSA_LABEL_RE = re.compile(r"\b(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}) \(([^()]*)\)")
# How an INFO finding counts the advisories it does not name.
_UNNAMED_RE = re.compile(r"; and \d+ more\. ")
# The rating that ends each advisory's label (`advisory_feed.Advisory.label`): the
# CVSS 3.x score in group 1, or a rating with no score, which matches with group 1 empty.
_RATING_RE = re.compile(r"CVSS 3\.x (\d+\.\d)(?=[);])|(?:GitHub|NVD) rates it [A-Z]+|\bunscored\b")
_LEVEL = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW,
          "INFO": Severity.INFO}


def at_most_medium(level: str) -> str:
    """MEDIUM, the level of a finding that cannot say which release runs, unless the
    advisory's own level is lower: a LOW advisory is never raised to MEDIUM."""
    return "LOW" if level == "LOW" else "MEDIUM"


def evidence_cves(evidence: str) -> frozenset[str]:
    """The CVE ids a finding of this rule names: its advisories', the only CVE
    ids its evidence holds. Empty for a finding that counts advisories it does not
    name, whose CVE ids are not all written down, so the engine never drops it."""
    if _UNNAMED_RE.search(evidence):
        return frozenset()
    return frozenset(_CVE_RE.findall(evidence))


def evidence_ids(evidence: str) -> frozenset[str]:
    """The ids a finding of this rule must see another rule report before it stands
    down: its advisories' CVE ids (`evidence_cves`), and the GHSA id of each advisory
    whose label names no CVE, such as one LiteLLM published only on its repository
    (GHSA-6g5v-v6mm-qqfv), which a version pin cites in its `incident_references`.
    An advisory with a CVE is still matched by its CVE alone. Empty for a finding
    that counts advisories it does not name."""
    cves = evidence_cves(evidence)
    if _UNNAMED_RE.search(evidence):
        return cves
    ghsa = {m.group(1) for m in _GHSA_LABEL_RE.finditer(evidence) if not _CVE_RE.search(m.group(2))}
    return cves | frozenset(ghsa)


def evidence_scores_low(evidence: str) -> bool:
    """Whether every advisory a finding of this rule names scores below 4.0 under
    CVSS 3.x, a LOW score that the feed's file, having no LOW level, holds at MEDIUM.
    Through 0.7.16 such a finding was MEDIUM; `advisory_feed.Advisory.level` now makes
    it LOW, so this test (the 18 Dec 2026 rule) passes no finding this release makes,
    and is kept so the pass judges a MEDIUM the same way whatever made it.

    Each advisory is named by `advisory_feed.Advisory.label`, whose last item is its
    rating: `CVSS 3.x 3.1`, `GitHub rates it MEDIUM`, `NVD rates it MEDIUM` or
    `unscored`. False when one advisory carries no score (its MEDIUM is the feed's
    guess, not a LOW score), when CISA's KEV catalog lists one (CRITICAL whatever its
    score), and for a finding that counts advisories it does not name."""
    if _UNNAMED_RE.search(evidence) or "; CISA KEV" in evidence:
        return False
    scores = _RATING_RE.findall(evidence)
    return bool(scores) and all(score and float(score) < 4.0 for score in scores)


# ---- one finding naming several advisories --------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Part:
    """One advisory a finding names: the level the finding carries for it, and the
    text a finding naming several lists it by."""

    advisory: Advisory
    level: str
    text: str

    @property
    def ids(self) -> frozenset[str]:
        """What another rule must report on the finding's line before this advisory
        leaves it: the ids `evidence_ids` reads from the advisory's label."""
        return evidence_ids(self.advisory.label())

    @property
    def rank(self) -> int:
        """`level` as the engine's stand-down pass compares it: a MEDIUM whose
        advisory scores below 4.0 counts as LOW (`evidence_scores_low`)."""
        severity = _LEVEL[self.level]
        if severity is Severity.MEDIUM and evidence_scores_low(self.advisory.label()):
            return Severity.LOW.numeric()
        return severity.numeric()


#: The attribute a finding of this module carries its `FeedGroup` in. Not a
#: `Finding` field, so no report writes it; `dataclasses.replace` drops it.
_GROUP = "_aak_feed_group"


@dataclasses.dataclass(frozen=True)
class FeedGroup:
    """The advisories one finding names, and how its evidence is written from them.

    The engine's stand-down pass (`engine._drop_known_vulns_a_rule_reports`) drops
    an advisory another rule reports on the finding's line, and `without` writes
    the finding again from the advisories left, at the highest level among them.
    """

    parts: tuple[Part, ...]
    render: Callable[[tuple[Part, ...]], str]

    def without(self, finding: Finding, covered: Callable[[Part], bool]) -> Finding | None:
        """`finding` with the advisories `covered` accepts left out: the same
        finding when there are none, None when it names nothing else."""
        left = tuple(part for part in self.parts if not covered(part))
        if not left:
            return None
        if len(left) == len(self.parts):
            return finding
        narrowed = dataclasses.replace(finding, severity=_LEVEL[_top(left)], evidence=self.render(left))
        setattr(narrowed, _GROUP, dataclasses.replace(self, parts=left))
        return narrowed


def feed_group(finding: Finding) -> FeedGroup | None:
    """The advisories a finding of this module names, or None for one it did not
    build (or one rebuilt by `dataclasses.replace`), judged by its evidence alone."""
    group = getattr(finding, _GROUP, None)
    return group if isinstance(group, FeedGroup) else None


def _top(parts: tuple[Part, ...]) -> str:
    """The highest level among the parts."""
    return max((part.level for part in parts), key=lambda level: _LEVEL[level].numeric())


def _grouped_finding(rel: str, line: int | None, parts: tuple[Part, ...],
                     render: Callable[[tuple[Part, ...]], str], rule: str = RULE) -> Finding:
    """One finding naming `parts`, the highest level first, then by advisory id."""
    parts = tuple(sorted(parts, key=lambda part: (-_LEVEL[part.level].numeric(), part.advisory.id)))
    finding = _finding(rel, render(parts), line, _top(parts), rule)
    setattr(finding, _GROUP, FeedGroup(parts, render))
    return finding


#: How many times a release that is itself listed as affected is followed to the next fix.
_MAX_FIX_HOPS = 8


def _order(ecosystem: str) -> Callable[[str], tuple[Any, ...]]:
    return lambda version: (version_order(ecosystem, version) or (), version)


def _and(ids: list[str]) -> str:
    return ids[0] if len(ids) == 1 else f"{', '.join(ids[:-1])} and {ids[-1]}"


def _fix_all(feed: AdvisoryFeed, ecosystem: str, name: str, parts: tuple[Part, ...],
             version: str | None) -> tuple[str | None, str]:
    """(the release, the sentence) a finding naming several advisories ends its list with.

    From the highest of their fixes (each advisory's fix for `version`, or, for a
    range or a launch that names no release, the highest fix it lists), it follows
    fixes up while an advisory in the feed lists the release, as `aak fix` does
    for this rule, and names the first release none lists. When one of them names
    no fix, or the walk reaches a release an advisory lists with no fix above it,
    the release is None and the sentence says no single release fixes them all and
    which advisory that is.
    """
    order = _order(ecosystem)
    count = len(parts)
    fixes: list[str] = []
    unfixed: list[str] = []
    for part in parts:
        advisory = part.advisory
        fixed = advisory.fix_for(version) if version is not None else (
            max(advisory.fixed, key=order) if advisory.fixed else None)
        if fixed:
            fixes.append(fixed)
        else:
            unfixed.append(advisory.id)
    if unfixed:
        return None, (f"No single release fixes all {count}: {_and(unfixed)} list"
                      f"{'s' if len(unfixed) == 1 else ''} no fixed release")
    current = max(fixes, key=order)
    for _ in range(_MAX_FIX_HOPS):
        listed = feed.match(ecosystem, name, current)
        if not listed:
            return current, f"{current} is the lowest release at or above all {count} fixes that no advisory lists"
        above: list[str] = []
        for advisory in listed:
            fixed = advisory.fix_for(current)
            if fixed is None:
                return None, (f"No single release fixes all {count}: {advisory.id} lists {current}, at or above "
                              "all their fixes, and no fixed release above it")
            above.append(fixed)
        current = max(above, key=order)
    return None, (f"No release at or above all {count} fixes that no advisory lists was found in "
                  f"{_MAX_FIX_HOPS} steps from them")


def _fixed_in(advisory: Advisory, version: str) -> str:
    """An advisory's fix for `version`, as a finding naming several lists it (the
    date-line note follows the release that fixes them all, once: `_fix_all_text`)."""
    fixed = advisory.fix_for(version)
    if fixed:
        return f", fixed in {fixed}"
    last = advisory.last_affected_for(version)
    return f", no fixed release listed, last affected {last}" if last else ", no fixed release listed"


def _listed(parts: tuple[Part, ...]) -> str:
    return "; ".join(part.text for part in parts)


def _feed_only(feed: AdvisoryFeed) -> str:
    return f" Feed: the {feed.origin} copy generated {feed.generated_at}."


def _fix_all_text(feed: AdvisoryFeed, ecosystem: str, name: str, parts: tuple[Part, ...],
                  version: str | None) -> tuple[str | None, str]:
    """`_fix_all`, its sentence ending with the date-line note when the release it
    names is on a line npm deprecated and no advisory of the finding lists a SemVer
    release (`_left_date_line`), said once for them all."""
    release, sentence = _fix_all(feed, ecosystem, name, parts, version)
    if release is None:
        return release, sentence
    tail = f"none of these {len(parts)} advisories lists any of those releases"
    notes = {_left_date_line(part.advisory, release, tail) for part in parts}
    return release, sentence + notes.pop() if len(notes) == 1 else sentence


def _release_text(feed: AdvisoryFeed, ecosystem: str, name: str, version: str, opening: str,
                  closing: str, after: str, parts: tuple[Part, ...]) -> str:
    """The evidence of a finding on one release: `<opening> <name> <version>, which
    ... lists as affected`, then `closing` (an override note, a cache's caveat)
    before the feed's note and `after` (go.mod's incomplete-list note) behind it."""
    if len(parts) == 1:
        advisory = parts[0].advisory
        return (f"{opening} {name} {version}, which {advisory.label()} lists as affected"
                f"{_fix(advisory, version)}{closing}{_feed_note(feed, advisory)}{after}")
    return (f"{opening} {name} {version}, which {len(parts)} advisories list as affected: {_listed(parts)}. "
            f"{_fix_all_text(feed, ecosystem, name, parts, version)[1]}{closing}.{_feed_only(feed)}{after}")


def _release_parts(advisories: list[Advisory], version: str) -> tuple[Part, ...]:
    return tuple(Part(advisory, advisory.level, f"{advisory.label()}{_fixed_in(advisory, version)}")
                 for advisory in advisories)


def _files(project_root: Path) -> tuple[list[Path], list[Path], list[Path]]:
    """(lockfiles, manifests, MCP configs in another client's dialect) under the
    root, in walk order: the files AAK-MALICIOUS-RELEASE-001 reads
    (`malicious_releases._files`), its image-reference files aside.

    The dialect configs were left out until a Registry `server.json` NuGet package
    became a `dnx` launch: an npm, PyPI or NuGet release pinned in Zed's settings,
    an MCPB manifest or a `server.json` reached the malicious-release feed and not
    this one, though the rule said it read what that rule reads."""
    lockfiles: list[Path] = []
    manifests: list[Path] = []
    dialects: list[Path] = []
    for path, kind in _release_files(project_root):
        if kind == "lockfile":
            lockfiles.append(path)
        elif kind == "manifest":
            manifests.append(path)
        elif kind == "mcp-dialect":
            dialects.append(path)
    return lockfiles, manifests, dialects


def _finding(rel: str, evidence: str, line: int | None, level: str, rule: str = RULE) -> Finding:
    finding = make_finding(rule, rel, evidence, line)
    severity = _LEVEL[level]
    return finding if finding.severity is severity else dataclasses.replace(finding, severity=severity)


_TOML_PACKAGE_RE = re.compile(r"^\[\[package\]\][ \t]*$", re.M)
_TOML_NAME_RE = re.compile(r'^name\s*=\s*"([^"\n]+)"', re.M)
_UV_ROOT_RE = re.compile(r'^source\s*=\s*\{\s*(?:virtual|editable)\s*=', re.M)
_UV_EXACT_RE = re.compile(r'\{\s*name\s*=\s*"([^"\n]+)"[^}\n]{0,200}?\bspecifier\s*=\s*"==\s*([^",\s]+)"')
_POETRY_DEPS_RE = re.compile(r"^\[package\.dependencies\][ \t]*$", re.M)
_POETRY_EXACT_RE = re.compile(
    r'^([A-Za-z0-9._-]+)\s*=\s*(?:"(?:==)?\s*(\d[^"*,<>=~^ \n]*)"|\{[^}\n]{0,200}?\bversion\s*=\s*"(?:==)?\s*(\d[^"*,<>=~^ \n]*)")',
    re.M,
)


def _exact_parents(text: str, reader_name: str) -> dict[tuple[str, str], tuple[str, bool]]:
    """(package, version) -> (the package that pins exactly that, is it this project).

    A uv.lock holds requirements for its workspace members only, under
    `[package.metadata]`; a poetry.lock holds them for every package under
    `[package.dependencies]`. One pass over the file, whatever the number of findings.
    """
    parents: dict[tuple[str, str], tuple[str, bool]] = {}
    if reader_name not in ("uv.lock", "poetry.lock"):
        return parents
    starts = [m.start() for m in _TOML_PACKAGE_RE.finditer(text)] + [len(text)]
    for start, stop in zip(starts, starts[1:]):
        block = text[start:stop]
        name = _TOML_NAME_RE.search(block)
        if name is None:
            continue
        if reader_name == "uv.lock":
            own = _UV_ROOT_RE.search(block) is not None
            pins = [(m.group(1), m.group(2)) for m in _UV_EXACT_RE.finditer(block)]
        else:
            own = False
            deps = _POETRY_DEPS_RE.search(block)
            body = block[deps.end():].split("\n[", 1)[0] if deps else ""
            pins = [(m.group(1), m.group(2) or m.group(3)) for m in _POETRY_EXACT_RE.finditer(body)]
        for package, version in pins:
            parents.setdefault((canonical_name("PyPI", package), version), (name.group(1), own))
    return parents


def _override_note(parents: dict[tuple[str, str], tuple[str, bool]], name: str, version: str) -> str:
    """What a lockfile says about why the release is held where it is. A fix cannot
    land while a parent pins the affected release exactly."""
    found = parents.get((canonical_name("PyPI", name), version))
    if found is None:
        return ""
    parent, own = found
    if own:
        return f"; {parent}, this project, pins {name} =={version} exactly, so raise that pin"
    return (f"; {parent} pins {name} =={version} exactly, so the upgrade needs an override "
            "(`[tool.uv] override-dependencies` or a pip constraint)")


@functools.lru_cache(maxsize=1)
def _date_line_packages() -> dict[tuple[str, str], dict[str, Any]]:
    """The reviewed list of packages that left a deprecated date line for SemVer."""
    path = Path(__file__).parent.parent / "data" / "date_line_packages.json"
    try:
        rows = loads_json(path.read_text(encoding="utf-8"), path)["packages"]
    except (OSError, ValueError, KeyError):
        return {}
    return {(row["ecosystem"], canonical_name(row["ecosystem"], row["name"])): row for row in rows}


def _touches_semver_line(advisory: Advisory, first: tuple[Any, ...], line: tuple[Any, ...]) -> bool:
    """Does the advisory place any bound or listed version between the first SemVer
    release and the start of the date line, the releases current installs resolve to?"""
    bounds = [key for row in advisory.ranges for key in (row.bounds or ())]
    listed = [version_order(advisory.ecosystem, version) for version in advisory.versions]
    return any(key is not None and first <= key < line for key in bounds + listed)


def _left_date_line(advisory: Advisory, fixed: str, tail: str = "this advisory lists none of those releases") -> str:
    """What to add when the fix an advisory names is on a date line npm deprecated.

    Four npm reference servers published date versions (2025.1.14 to 2026.8.31), then
    went back to SemVer at 1.0.0 in October 2026, and npm now marks the date line
    deprecated. An advisory written before that names 2025.7.1 as the fix, so a project
    on 0.6.2 was sent to a deprecated release when any SemVer one is outside the
    advisory. This says so only for an advisory that leaves the SemVer line alone; a
    later one that lists 1.x, or fixes in it, keeps its own wording.
    """
    row = _date_line_packages().get((advisory.ecosystem, canonical_name(advisory.ecosystem, advisory.name)))
    if row is None:
        return ""
    fixed_key = version_order(advisory.ecosystem, fixed)
    first = version_order(advisory.ecosystem, row["semver_from"])
    line = version_order(advisory.ecosystem, row["date_line_from"])
    if fixed_key is None or first is None or line is None or fixed_key < line:
        return ""
    if _touches_semver_line(advisory, first, line):
        return ""
    return (f", on the date line npm has since deprecated: {row['name']} went back to semantic versioning at "
            f"{row['semver_from']} on {row['semver_published']}, and {tail}")


def _fix(advisory: Advisory, version: str) -> str:
    fixed = advisory.fix_for(version)
    if fixed:
        return f"; it is fixed in {fixed}{_left_date_line(advisory, fixed)}"
    last = advisory.last_affected_for(version)
    if last:  # a CNA's `lessThanOrEqual`: IBM's Langflow records end at 1.12.8 and name no fix
        return f"; the advisory lists no fixed release, and {last} as the last affected one"
    return "; the advisory lists no fixed release"


def _feed_note(feed: AdvisoryFeed, advisory: Advisory) -> str:
    where = f" ({advisory.url})" if advisory.url else ""
    return f"{where}. Feed: the {feed.origin} copy generated {feed.generated_at}."


def _lockfile_findings(
    path: Path, rel: str, feed: AdvisoryFeed, resolved: dict[tuple[Path, str], set[str]]
) -> list[Finding]:
    kind = dependency_kind(path)
    if kind is None:
        return []
    ecosystem, reader_name = kind
    wanted = feed.names(ecosystem)
    if not wanted:
        return []
    text = read_text(path, read_limit(reader_name))
    if text is None:
        return []
    findings: list[Finding] = []
    # A `require`, or a manifest's version, states what the build asks for, which it may
    # raise, so a go.mod or a manifest requires a release where a lockfile resolves one.
    opening = f"{path.name} {verb(reader_name)}"
    note = go_mod_incomplete_note(text) if reader_name == "go.mod" else ""
    parents: dict[tuple[str, str], tuple[str, bool]] | None = None
    for name, rows in sorted(entries(text, reader_name, wanted).items()):
        resolved.setdefault((path.parent, ecosystem), set()).add(name)
        releases: dict[str, int] = {}  # release -> its first line, in file order
        for line, version in rows:
            if not version or version in releases:
                continue
            if len(releases) == MAX_RELEASES_PER_PACKAGE:
                break
            releases[version] = line
        advisories = feed.advisories(ecosystem, name)
        for version, line in releases.items():
            hit = [advisory for advisory in advisories if advisory.matches(version)]
            if not hit:
                continue
            if parents is None:
                parents = _exact_parents(text, reader_name)
            render = functools.partial(_release_text, feed, ecosystem, name, version, opening,
                                       _override_note(parents, name, version), note)
            findings.append(_grouped_finding(rel, line, _release_parts(hit, version), render))
    return findings


def _affected_spans(advisory: Advisory) -> Spans:
    """The releases an advisory lists, on release triples (`_versions`), the
    form a declaration's range is read in."""
    return interval_spans(((row.introduced, row.fixed, row.last_affected) for row in advisory.ranges),
                          advisory.versions)


def _below(advisory: Advisory, date_line: bool = True) -> str:
    """An advisory's fixes, as a finding on a range or a launch names them; a finding
    naming several advisories gives the date-line note once (`_fix_all_text`)."""
    if advisory.fixed:
        note = _left_date_line(advisory, advisory.fixed[-1]) if date_line else ""
        return f", fixed in {', '.join(advisory.fixed)}{note}"
    last = sorted({row.last_affected for row in advisory.ranges if row.last_affected is not None})
    return f", no fixed release listed, last affected {', '.join(last)}" if last else ", no fixed release listed"


def _range_text(feed: AdvisoryFeed, ecosystem: str, declaration: Declaration, file_name: str,
                parts: tuple[Part, ...]) -> str:
    """The evidence of a finding on a range every release of which is affected."""
    if len(parts) == 1:
        advisory = parts[0].advisory
        return (f"every release `{declaration.text}` in {file_name} admits is one {advisory.label()} lists as "
                f"affected{_below(advisory)}{_feed_note(feed, advisory)}")
    return (f"every release `{declaration.text}` in {file_name} admits is one that each of {len(parts)} "
            f"advisories lists as affected: {_listed(parts)}. "
            f"{_fix_all_text(feed, ecosystem, declaration.name, parts, None)[1]}.{_feed_only(feed)}")


def _manifest_findings(
    path: Path, rel: str, feed: AdvisoryFeed, resolved: dict[tuple[Path, str], set[str]],
    declared: tuple[tuple[Declaration, ...], Callable[[Declaration], int | None]] | None = None,
) -> list[Finding]:
    """The findings on a file's declarations: a manifest's, read here, or the
    launches of an MCP config in another client's dialect, read by the caller
    (`malicious_releases._dialect_declared`)."""
    if declared is None:
        declared = _declared(path)
    if declared is None:
        return []
    found, line_of = declared
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for declaration in found:
        ecosystem = _REGISTRY.get(declaration.ecosystem or "")
        if ecosystem is None:
            continue  # a program run by name names no registry
        advisories = feed.advisories(ecosystem, declaration.name)
        if advisories:
            findings.extend(_declaration_findings(path, rel, feed, resolved, declaration, ecosystem,
                                                  advisories, line_of(declaration), seen))
    return findings


def _declaration_findings(
    path: Path, rel: str, feed: AdvisoryFeed, resolved: dict[tuple[Path, str], set[str]],
    declaration: Declaration, ecosystem: str, advisories: tuple[Advisory, ...], line: int | None,
    seen: set[tuple[str, str]],
) -> list[Finding]:
    findings: list[Finding] = []
    pinned = exact_pin(declaration)
    if pinned is None and declaration.kind == "launch":
        return _launch_findings(path, rel, feed, declaration, ecosystem, advisories, line, seen)
    spans = None if pinned is not None else parse_range(declaration.version, declaration.dialect)
    partial: list[Advisory] = []
    every: list[Advisory] = []  # the advisories that list the pinned release, or every release the range admits
    for advisory in advisories:
        if (advisory.id, declaration.text) in seen:
            continue
        if pinned is not None:
            if not advisory.matches(pinned):
                continue
        else:
            if not spans:
                continue  # no readable version, or a range that admits nothing
            overlap = intersect(spans, _affected_spans(advisory))
            if not overlap:
                continue
            if overlap != spans:
                partial.append(advisory)
                continue
        seen.add((advisory.id, declaration.text))
        every.append(advisory)
    if every and pinned is not None:
        render = functools.partial(_release_text, feed, ecosystem, declaration.name, pinned,
                                   f"`{declaration.text}` in {path.name} installs", "", "")
        findings.append(_grouped_finding(rel, line, _release_parts(every, pinned), render))
    elif every:
        parts = tuple(Part(advisory, advisory.level, f"{advisory.label()}{_below(advisory, False)}")
                      for advisory in every)
        render = functools.partial(_range_text, feed, ecosystem, declaration, path.name)
        findings.append(_grouped_finding(rel, line, parts, render))
    name = canonical_name(ecosystem, declaration.name)
    if partial and name not in resolved.get((path.parent, ecosystem), ()) and ("", declaration.text) not in seen:
        seen.add(("", declaration.text))
        listed = "; ".join(f"{advisory.label()}{_below(advisory)}" for advisory in partial[:_NAMED])
        rest = f"; and {len(partial) - _NAMED} more" if len(partial) > _NAMED else ""
        lists = "an advisory lists" if len(partial) == 1 else f"{len(partial)} advisories list"
        findings.append(_finding(
            rel,
            f"`{declaration.text}` in {path.name} admits releases {lists} as affected, and releases "
            f"it does not: {listed}{rest}. No lockfile beside it says which release is installed. "
            f"Feed: the {feed.origin} copy generated {feed.generated_at}.",
            line,
            "INFO",
        ))
    return findings


# ---- AAK-KNOWN-VULN-003: a launch that pins no release ------------------------------------


def _affected_text(advisory: Advisory) -> str:
    """Which releases an advisory lists, as a finding says it: `below 0.22.6`."""
    parts: list[str] = []
    for row in advisory.ranges:
        start = "" if row.introduced in ("0", "") else f"from {row.introduced} "
        if row.fixed is not None:
            parts.append(f"{start}below {row.fixed}")
        elif row.last_affected is not None:
            parts.append(f"{start}through {row.last_affected}")
        else:
            parts.append(f"{start}onward" if start else "every release")
    if advisory.versions:
        listed = sorted(advisory.versions, key=lambda v: (version_order(advisory.ecosystem, v) or (), v))
        shown = ", ".join(listed[:5]) + (f" and {len(listed) - 5} more" if len(listed) > 5 else "")
        parts.append(f"{shown} (listed)")
    return "; ".join(parts) or "releases it lists"


def _open_ended(advisory: Advisory) -> bool:
    """Does the advisory list releases with no end, so the newest release is affected too?"""
    return any(row.fixed is None and row.last_affected is None for row in advisory.ranges)


def _launch_fix(declaration: Declaration, ecosystem: str, advisory: Advisory) -> str:
    if not advisory.fixed:
        return ("The advisory names no fixed release, so every release the launch can fetch past its "
                "start is affected: stop launching the package, or keep the flawed component unreachable.")
    fixed = max(advisory.fixed, key=lambda v: (version_order(ecosystem, v) or (), v))
    return _launch_pin(declaration, ecosystem, fixed, "the advisory's range")


def _launch_fix_all(feed: AdvisoryFeed, declaration: Declaration, ecosystem: str, parts: tuple[Part, ...]) -> str:
    """`_launch_fix` for a launch several advisories list: the release `_fix_all`
    names, or, when an advisory names no fix, what to do instead."""
    unfixed = [part.advisory.id for part in parts if not part.advisory.fixed]
    if unfixed:
        return (f"{_and(unfixed)} name{'s' if len(unfixed) == 1 else ''} no fixed release, so every release the "
                "launch can fetch past its start is affected: stop launching the package, or keep the flawed "
                "component unreachable.")
    fixed, summary = _fix_all_text(feed, ecosystem, declaration.name, parts, None)
    if fixed is None:
        return f"{summary}: stop launching the package, or keep the flawed component unreachable."
    return f"{summary}. " + _launch_pin(declaration, ecosystem, fixed, "every advisory's range")


def _launch_pin(declaration: Declaration, ecosystem: str, fixed: str, outside: str) -> str:
    launcher = declaration.text[: -len(declaration.spec)].strip() if declaration.spec else declaration.text.split(" ")[0]
    if ecosystem == "NuGet":
        # The text may go on past the spec (`dnx Pkg --version 1.*`); the launcher is what precedes it.
        launcher = declaration.text.partition(" " + declaration.spec)[0] if declaration.spec else "dnx"
        example = f"{launcher} {declaration.name}@{fixed}"
    elif ecosystem == "npm":
        example = f"{launcher} -y {declaration.name}@{fixed}" if launcher == "npx" else f"{launcher} {declaration.name}@{fixed}"
    else:
        example = f"{launcher} {declaration.name}=={fixed}"
    return (f"The release that runs is whichever {launcher} resolves or finds in its cache, which this config "
            f"does not control. Pin a release outside {outside}: `{example}` or later.")


def _launch_findings(
    path: Path, rel: str, feed: AdvisoryFeed, declaration: Declaration, ecosystem: str,
    advisories: tuple[Advisory, ...], line: int | None, seen: set[tuple[str, str]],
) -> list[Finding]:
    """AAK-KNOWN-VULN-003 for one launch that pins no release.

    A launch with no version or a tag (`@latest`) can fetch any release, and one
    with a range only those it admits, read on release triples as the pin table
    reads ranges; a git URL or a local path fetches nothing from the registry
    and is not judged. One finding per launch (a server of a top-level server map,
    or the launch text), naming every advisory whose releases it admits, each at
    its own level (`Part.level`), the finding at the highest. The evidence opens with the launch's
    `launch_head`, as AAK-MALICIOUS-RELEASE-002's does, so the engine stands
    AAK-SUPPLY-001 and AAK-MCP-007 down on the same launch.
    """
    if not is_registry_spec(declaration.ecosystem, declaration.spec):
        return []
    text = declaration.version.strip()
    spans = parse_range(text, declaration.dialect) if text else None
    admitted = spans if spans is not None else _EVERY_RELEASE
    where = declaration.path[:2]
    server = where[1] if len(where) == 2 and where[0] in MCP_SERVER_KEYS and isinstance(where[1], str) else None
    head = (f"{launch_head(server, declaration.spec)} is launched by `{declaration.text}` in {path.name}"
            if server is not None and declaration.spec else f"`{declaration.text}` in {path.name} is a launch")
    state = unpinned_state(declaration, "affected releases")
    # npx's and uv's caches are read with `--include-user-config`; dnx's NuGet packages folder is not.
    cache = ("The NuGet packages folder dnx runs it from (`dotnet nuget locals global-packages --list` "
             "prints it) may hold an affected release already fetched, and AAK does not read it"
             if declaration.ecosystem == "nuget" else
             "`aak scan --include-user-config` reads npx's and uv's caches for an affected release already fetched")
    parts: list[Part] = []
    for advisory in advisories:
        key = (RULE_LAUNCH + "\0" + advisory.id, repr((declaration.text, declaration.spec, where)))
        if key in seen:
            continue
        overlap = intersect(admitted, _affected_spans(advisory))
        if not overlap:
            continue  # the range admits no release the advisory lists
        seen.add(key)
        exact = _open_ended(advisory) or (spans is not None and overlap == spans)
        level = advisory.level if exact else at_most_medium(advisory.level)
        parts.append(Part(advisory, level, f"{advisory.label()}: {_affected_text(advisory)}{_below(advisory, False)}"))
    if not parts:
        return []
    render = functools.partial(_launch_text, feed, declaration, ecosystem, f"{head} {state}", cache)
    return [_grouped_finding(rel, line, tuple(parts), render, RULE_LAUNCH)]


def _launch_text(feed: AdvisoryFeed, declaration: Declaration, ecosystem: str, opening: str, cache: str,
                 parts: tuple[Part, ...]) -> str:
    """The evidence of an AAK-KNOWN-VULN-003 finding, opening with the launch's head."""
    if len(parts) == 1:
        advisory = parts[0].advisory
        return (f"{opening}, and {advisory.label()} lists {declaration.name} {_affected_text(advisory)} "
                f"as affected{_below(advisory)}. {_launch_fix(declaration, ecosystem, advisory)} "
                f"{cache}{_feed_note(feed, advisory)}")
    return (f"{opening}, and {len(parts)} advisories list releases of {declaration.name} as affected: "
            f"{_listed(parts)}. {_launch_fix_all(feed, declaration, ecosystem, parts)} {cache}.{_feed_only(feed)}")


def _installed_findings(project_root: Path, feed: AdvisoryFeed, scanned: set[str],
                        reported: set[Path]) -> list[Finding]:
    findings: list[Finding] = []
    for site_dir in site_package_dirs(project_root):
        for entry in site_entries(site_dir):
            if not entry.name.endswith(".dist-info") or not entry.is_dir(follow_symlinks=False):
                continue
            name, sep, version = entry.name[: -len(".dist-info")].rpartition("-")
            if not sep or not name or not version:
                continue
            advisories = feed.match("PyPI", name, version)
            if not advisories:
                continue
            directory = Path(entry.path)
            reported.add(resolved(directory))
            metadata = directory / "METADATA"
            where = metadata if metadata.is_file() else directory
            rel = where.relative_to(project_root).as_posix()
            scanned.add(rel)
            line = _version_line(metadata) if where is metadata else None
            render = functools.partial(_release_text, feed, "PyPI", name, version,
                                       f"`{directory.relative_to(project_root).as_posix()}` is an installed", "", "")
            findings.append(_grouped_finding(rel, line, _release_parts(advisories, version), render))
    return findings


def _cache_findings(feed: AdvisoryFeed, scanned: set[str], reported: set[Path]) -> list[Finding]:
    """Releases an advisory lists in the launchers' caches on this host: one finding
    per cache path and package, naming every advisory that lists the release."""
    findings: list[Finding] = []
    for cached in [*npx_cached(feed.names("npm")), *uv_cached(feed.names("PyPI"))]:
        if cached.real in reported:
            continue  # the scan root holds this copy, and reported it
        advisories = feed.match(cached.ecosystem, cached.name, cached.version)
        if not advisories:
            continue
        shown = cached.where.as_posix()
        scanned.add(shown)
        render = functools.partial(_release_text, feed, cached.ecosystem, cached.name, cached.version,
                                   f"{cached.launcher} cache at {cached.directory.as_posix()} holds",
                                   "; a launch that pins no release can run it", "")
        findings.append(_grouped_finding(shown, cached.line, _release_parts(advisories, cached.version), render))
    return findings


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """Report locked, pinned, installed or cached releases an advisory lists as
    affected, and launches that pin no release of a package with an advisory.

    Args:
        project_root: The root directory of the project, or an unpacked image
            root filesystem.
        include_user_config: Also read this host's npx and uv caches, outside the
            project, and every client's user MCP config the surface table lists
            (`aak scan --include-user-config`). Off by default.
        surface_scope: `machine` (`aak scan --machine`) reads the user's and the
            machine-wide MCP configs and the launcher caches alone.

    Returns:
        A tuple of (list of findings, set of scanned file paths: relative to the
        root, absolute for a cache or a user's config outside it).
    """
    feed = load_feed()
    if feed.kev.problem:
        # One INFO note (AAK-INTERNAL-SCANNER-FAIL) for the scan, not one per finding.
        refuse(advisory_feed.BUNDLED_KEV, f"CISA's KEV catalog could not be read: {feed.kev.problem}, so an "
               "advisory CISA lists as known exploited is reported at its own severity, not CRITICAL")
    findings: list[Finding] = []
    scanned: set[str] = set()
    resolved: dict[tuple[Path, str], set[str]] = {}  # (directory, registry) -> packages a lockfile there resolves
    project, user, system = surfaces.scope_reach(include_user_config, surface_scope)
    lockfiles, manifests, dialects = _files(project_root) if project else ([], [], [])
    for path in lockfiles:
        rel = path.relative_to(project_root).as_posix()
        scanned.add(rel)
        findings.extend(_lockfile_findings(path, rel, feed, resolved))
    for path in manifests:
        rel = path.relative_to(project_root).as_posix()
        scanned.add(rel)
        findings.extend(_manifest_findings(path, rel, feed, resolved))
    for path in dialects:
        config = load_mcp_config(path)
        if config is None:
            continue  # a `manifest.json` or `server.json` of another program
        rel = path.relative_to(project_root).as_posix()
        scanned.add(rel)
        findings.extend(_manifest_findings(path, rel, feed, resolved, _dialect_declared(config)))
    for located in surfaces.host_mcp_files(user=user, system=system) if user or system else ():
        rel = shown_path(located.path, project_root)
        config = load_mcp_config(located.path)
        if config is None or rel in scanned:
            continue  # unreadable, or a user file that is the project's own (the scanned root is the home)
        scanned.add(rel)
        findings.extend(_manifest_findings(located.path, rel, feed, resolved, _dialect_declared(config)))
    reported: set[Path] = set()
    if project:
        findings.extend(_installed_findings(project_root, feed, scanned, reported))
    if user:
        findings.extend(_cache_findings(feed, scanned, reported))
    return findings, scanned


__all__ = ["MAX_RELEASES_PER_PACKAGE", "RULE", "RULE_LAUNCH", "evidence_cves", "evidence_ids", "scan"]
