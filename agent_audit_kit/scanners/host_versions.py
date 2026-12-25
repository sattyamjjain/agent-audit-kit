"""The installed release of an MCP host on this machine, LM Studio first.

LM Studio is an MCP host AAK lists as active (`surfaces.CLIENTS`, `lm-studio`): it
runs the servers `~/.lmstudio/mcp.json` lists, and AAK reads that file under
`aak scan --machine`. Two advisories name the app itself: CVE-2026-133995
(ZDI-26-1121, code generated from an MCP server's tool schema, fixed in 0.4.16) and
CVE-2026-119979 (a path traversal in the model downloader, fixed in 0.4.22+1). The
app ships from lmstudio.ai and no registry, so no project declares it and no pin
can judge it (CHANGELOG.cves.md ruled 119979 out of scope for pins in November).
What is installed on a machine can be read, though, and this module reads it,
under `aak scan --machine` and `--include-user-config` only. A project scan reads
nothing: a copy of these files committed to a repository says nothing about the
machine that scans it.

Where LM Studio records its version, as far as AAK has confirmed it:

* The macOS bundle's `Contents/Info.plist`, `CFBundleShortVersionString`: `0.3.26`
  in the install log of Installomator pull request 2557, `0.4.21+2` as the version
  its pull request 3187 expects, `0.4.28+2` in a captured install. Installomator's
  LM Studio label reads the installed version from that key. The bundle is looked for at `/Applications/LM Studio.app`, a
  machine-wide path read under `--machine` only, and `~/Applications/LM Studio.app`.
* `~/.lmstudio/.internal/historical-version-info.json`, which LM Studio writes when
  it runs: a `targetHistories` list with one entry per product (`lmstudio`, and
  `daemon` for the headless llmster), each with `lastRecordedAppVersion` and
  `lastRecordedAppBuildVersion`, or in older releases the desktop's version at the
  top level, under the misspelt key `lastRecorderdAppVersion`. Readers outside
  LM Studio (NVIDIA's Personal AI Router, tuminoid's llm-local-servers) read it the
  same way. It is the only source on Windows and Linux: AAK found no file an
  installer writes the version into there, so an AppImage, a Windows install
  folder and a `.deb` are not read. The record says what ran last, not what is
  installed: NVIDIA's reader notes it still describes the previous launch after an
  update, so a finding from it says where the version came from.

The first bundle version read wins over the record, and every bundle found is
judged (two installs are two findings). The `daemon` entry is never judged: no
llmster fix is published. A version is `X.Y.Z` with an optional build number after
`+` (how the bundle and the advisories write it) or `-` (the download file names).
A fix with a build number (`0.4.22+1`) is compared build by build; an installed
0.4.22 with no build number read is judged affected, and its finding says so. Any
other shape, an unreadable file or a missing version is AAK-MCP-HOST-VERSION-001
(INFO): LM Studio is there and nothing judged it. No version is ever guessed.

Advisories come from `data/host_advisories.json` (the rows of
`runtime_advisories.json`, with a `rule` key naming each rule), read from the
package alone: `aak update` does not write it.
"""

from __future__ import annotations

import json
import plistlib
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.parsers.expat import ExpatError

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding

from ._helpers import (
    CONFIG_MAX_BYTES,
    find_line_number,
    loads_json,
    make_finding,
    read_bytes_capped,
    refuse,
    refusing_overflow,
    relative_posix,
    shown_path,
)

NOT_READ_RULE = "AAK-MCP-HOST-VERSION-001"
#: The rules the advisory rows name (their `rule` key), spelt here too, so the rule
#: pages and a machine scan's rule count credit this module with them
#: (`rule_owners.named_in_code` reads code, not data). A row naming another rule is
#: not loaded; `tests/test_host_versions.py` holds the rows to this tuple.
ADVISORY_RULES = ("AAK-LMSTUDIO-CVE-2026-133995-001", "AAK-LMSTUDIO-CVE-2026-119979-001")
SUBJECT = "lm-studio"

_DATA = Path(__file__).resolve().parent.parent / "data" / "host_advisories.json"

#: The bundle below `/Applications` (machine-wide) and `~/Applications` (the user's).
_BUNDLE = ("Applications", "LM Studio.app")
_PLIST = ("Contents", "Info.plist")
_PLIST_KEY = "CFBundleShortVersionString"
#: LM Studio's home and the files below it this module reads or looks for.
_HOME = ".lmstudio"
_MCP_FILE = "mcp.json"
_HISTORY = (".internal", "historical-version-info.json")
_HISTORY_TARGET = "lmstudio"
_HISTORY_VERSION = "lastRecordedAppVersion"
_HISTORY_BUILD = "lastRecordedAppBuildVersion"
#: The desktop version's key before per-product records, spelt as LM Studio spelt it.
_LEGACY_VERSION = "lastRecorderdAppVersion"

#: `X.Y.Z`, then a build number after `+` or `-`. Each number is at most nine digits,
#: so a crafted record cannot make `int()` slow, or raise, on a long run of digits.
_VERSION_RE = re.compile(r"(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:[+-](\d{1,9}))?")
#: How much of a version string that is not read the INFO finding quotes.
_SHOWN_MAX = 60

#: What plistlib raises on a file that is not a plist it can read. XML with an entity
#: declaration is refused as `InvalidFileException`; malformed XML raises expat's
#: own error; a binary plist's dictionary with a list for a key raises TypeError.
_PLIST_ERRORS = (ValueError, ExpatError, TypeError, struct.error, OverflowError, IndexError, KeyError)
#: An XML `<integer>` this long is refused before plistlib reads it: where Python has
#: no limit on the digits `int()` converts (3.9 before 3.9.14), a 1 MB one took 4.4 s.
_LONG_INTEGER_RE = re.compile(rb"<integer>[^<]{65}")

Version = tuple[int, int, int]


@dataclass(frozen=True)
class Advisory:
    """One row of `data/host_advisories.json`."""

    id: str
    rule: str
    fixed_by_line: dict[str, str]
    unfixed_lines_affected: bool


@dataclass(frozen=True)
class Reading:
    """A version read from one file."""

    path: Path
    text: str  # as written, build included
    base: Version
    build: int | None
    source: str  # how the evidence names where it came from
    line: int | None


def load_advisories(path: Path = _DATA) -> list[Advisory]:
    """The advisories for LM Studio in the bundled host advisory file."""
    raw = loads_json(read_bytes_capped(path, CONFIG_MAX_BYTES), path)
    out: list[Advisory] = []
    for row in raw.get("advisories", []):
        if row.get("subject") != SUBJECT or row.get("rule") not in ADVISORY_RULES:
            continue
        out.append(Advisory(
            id=row["id"],
            rule=row["rule"],
            fixed_by_line={str(k): str(v) for k, v in row.get("fixed_by_line", {}).items()},
            unfixed_lines_affected=row.get("unfixed_lines_affected") is True,
        ))
    return out


def parse_version(text: str) -> tuple[Version, int | None] | None:
    """`(major, minor, patch)` and the build number, or None for any other shape."""
    m = _VERSION_RE.fullmatch(text)
    if m is None:
        return None
    base = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return base, (int(m.group(4)) if m.group(4) is not None else None)


def _line(base: Version) -> str:
    return f"{base[0]}.{base[1]}"


def _line_key(line: str) -> tuple[int, ...]:
    return tuple(int(part) for part in line.split("."))


def judge(advisory: Advisory, base: Version, build: int | None) -> str | None:
    """Why the release carries the advisory's flaw, or None when it does not.

    A line with a fixed release is affected below it. A fix with a build number is
    compared build by build at its own release, and a release there with no build
    number read is affected. A line with no fixed release is affected when it is
    older than the newest line with one, and a newer line is taken to carry the fix,
    as `runtime_advisories.judge` takes it.
    """
    line = _line(base)
    fixed = advisory.fixed_by_line.get(line)
    if fixed is not None:
        parsed = parse_version(fixed)
        if parsed is None:
            return None
        fixed_base, fixed_build = parsed
        if base < fixed_base:
            return f"fixed in {fixed}"
        if base > fixed_base or fixed_build is None:
            return None
        if build is None:
            return f"fixed in {fixed}; no build number of {_dotted(base)} was read, so it is judged affected"
        return f"fixed in {fixed}" if build < fixed_build else None
    if not advisory.unfixed_lines_affected or not advisory.fixed_by_line:
        return None
    newest = max(advisory.fixed_by_line, key=_line_key)
    if _line_key(line) >= _line_key(newest):
        return None
    fixes = ", ".join(advisory.fixed_by_line[k] for k in sorted(advisory.fixed_by_line, key=_line_key))
    return f"no fixed release on the {line} line; fixed in {fixes}"


def _dotted(base: Version) -> str:
    return ".".join(str(n) for n in base)


def _tilde(path: Path) -> str:
    """`path` as the evidence names it: `~/...` below the home directory."""
    home = Path.home()
    try:
        return "~/" + relative_posix(path, home)
    except ValueError:
        return path.as_posix()


def _system_bundle() -> Path:
    """`/Applications/LM Studio.app`, below the directory tests stand in for `/`."""
    root = surfaces._SYSTEM_ROOT if surfaces._SYSTEM_ROOT is not None else Path("/")
    return root.joinpath(*_BUNDLE)


def _bundles(user: bool, system: bool) -> list[Path]:
    out: list[Path] = []
    if system:
        out.append(_system_bundle())
    if user:
        out.append(Path.home().joinpath(*_BUNDLE))
    return out


def _is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _exists(path: Path) -> bool:
    try:
        return path.exists()
    except OSError:
        return False


def _shown(value: object) -> str:
    text = str(value)
    return json.dumps(text[:_SHOWN_MAX] + ("..." if len(text) > _SHOWN_MAX else ""))


def _read_plist(plist: Path) -> tuple[Reading | None, str]:
    """The version in one bundle's Info.plist, or None and why none was read."""
    try:
        data = read_bytes_capped(plist, CONFIG_MAX_BYTES)
    except OSError as exc:
        return None, f"{_tilde(plist)} was not read ({exc.strerror or type(exc).__name__})"
    if not data.startswith(b"bplist") and _LONG_INTEGER_RE.search(data):
        refuse(plist, "an <integer> longer than 64 characters")
        return None, f"{_tilde(plist)} holds an <integer> too long to read"
    parsed: Any = None
    with refusing_overflow(plist, "property list"):
        try:
            parsed = plistlib.loads(data)
        except _PLIST_ERRORS:
            return None, f"{_tilde(plist)} is not a property list AAK could parse"
    if parsed is None:
        return None, f"{_tilde(plist)} is nested too deep to read"
    value = parsed.get(_PLIST_KEY) if isinstance(parsed, dict) else None
    if not isinstance(value, str):
        return None, f"{_tilde(plist)} has no {_PLIST_KEY} string"
    version = parse_version(value)
    if version is None:
        return None, f"{_tilde(plist)} gives {_PLIST_KEY} {_shown(value)}, not a release number AAK reads"
    line = None
    if not data.startswith(b"bplist"):
        # The whole element, so a longer key that starts with the same name is not taken for it.
        line = find_line_number(data.decode("utf-8", "replace"), f"<key>{_PLIST_KEY}</key>")
    return Reading(plist, value, version[0], version[1], f"{_PLIST_KEY} in {_tilde(plist)}", line), ""


def _history_entry(doc: object) -> tuple[object, object, str] | None:
    """The desktop app's (version, build, key) in a parsed history record."""
    if not isinstance(doc, dict):
        return None
    targets = doc.get("targetHistories")
    if isinstance(targets, list):
        for target in targets:
            if isinstance(target, dict) and target.get("target") == _HISTORY_TARGET:
                return target.get(_HISTORY_VERSION), target.get(_HISTORY_BUILD), f'"{_HISTORY_TARGET}"'
    if _LEGACY_VERSION in doc:
        return doc.get(_LEGACY_VERSION), doc.get(_HISTORY_BUILD), f'"{_LEGACY_VERSION}"'
    return None


def _build_text(build: object) -> str | None:
    """A build number as written: a string of digits or a whole number."""
    if isinstance(build, bool):
        return None
    if isinstance(build, int) and 0 <= build < 10**9:
        return str(build)
    if isinstance(build, str) and build.isascii() and build.isdigit() and len(build) <= 9:
        return build
    return None


def _read_history(history: Path) -> tuple[Reading | None, str]:
    """The desktop version LM Studio recorded when it ran, or None and why none was read."""
    try:
        text = read_bytes_capped(history, CONFIG_MAX_BYTES).decode("utf-8-sig")
        doc = loads_json(text, history)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else "not JSON AAK could parse"
        return None, f"{_tilde(history)} was not read ({reason})"
    entry = _history_entry(doc)
    if entry is None:
        return None, f"{_tilde(history)} records no {_HISTORY_TARGET} version"
    version, build, key = entry
    if not isinstance(version, str):
        return None, f"{_tilde(history)} records no {_HISTORY_TARGET} version"
    shown = version
    build_text = _build_text(build)
    if build_text is not None and "+" not in version and "-" not in version:
        shown = f"{version}+{build_text}"
    parsed = parse_version(shown)
    if parsed is None:
        return None, f"{_tilde(history)} records {_shown(shown)}, not a release number AAK reads"
    source = f"recorded when LM Studio last ran, in {_tilde(history)}; a release installed since is not seen"
    return Reading(history, shown, parsed[0], parsed[1], source, find_line_number(text, key)), ""


def _readings(
    user: bool, system: bool, scanned: set[str], root: Path,
) -> tuple[list[Reading], list[str], Path | None]:
    """Every version read, the reasons none was read, and the first file that shows
    LM Studio is installed (None when nothing does)."""
    readings: list[Reading] = []
    reasons: list[str] = []
    marker: Path | None = None
    for bundle in _bundles(user, system):
        if not _is_dir(bundle):
            continue
        plist = bundle.joinpath(*_PLIST)
        marker = marker or (plist if _exists(plist) else bundle)
        if not _exists(plist):
            reasons.append(f"{_tilde(bundle)} has no {'/'.join(_PLIST)}")
            continue
        scanned.add(shown_path(plist, root))
        reading, reason = _read_plist(plist)
        if reading is not None:
            readings.append(reading)
        else:
            reasons.append(reason)
    if not user:
        return readings, reasons, marker
    home = Path.home() / _HOME
    history = home.joinpath(*_HISTORY)
    if not readings and _exists(history):
        marker = marker or history
        scanned.add(shown_path(history, root))
        reading, reason = _read_history(history)
        if reading is not None:
            readings.append(reading)
        else:
            reasons.append(reason)
    mcp = home / _MCP_FILE
    if marker is None and _exists(mcp):
        marker = mcp
    if marker is not None and not readings and not reasons:
        looked = " or ".join(_tilde(bundle) for bundle in _bundles(user, system))
        reasons.append(f"no {looked}, and no {_tilde(history)}")
    return readings, reasons, marker


def _not_read(marker: Path, reasons: list[str], root: Path, advisories: list[Advisory]) -> Finding:
    ids = ", ".join(advisory.id for advisory in advisories)
    return make_finding(
        NOT_READ_RULE, shown_path(marker, root),
        f"LM Studio found ({_tilde(marker)}), version not read: {'; '.join(reasons)}. "
        f"Not judged against {ids}",
    )


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """Report an installed LM Studio below an advisory's fix.

    Args:
        project_root: The scan root. Never read: the files this module reads are
            this machine's, not a project's.
        include_user_config: Read this user's LM Studio files (`~/Applications`,
            `~/.lmstudio`). Off by default, and a project scan reads nothing.
        surface_scope: `machine` (`aak scan --machine`) also reads the machine-wide
            bundle under `/Applications`.

    Returns:
        A tuple of (list of findings, set of scanned file paths: relative to the
        root, absolute outside it).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    _project, user, system = surfaces.scope_reach(include_user_config, surface_scope)
    if not user and not system:
        return findings, scanned
    readings, reasons, marker = _readings(user, system, scanned, project_root)
    if not readings and marker is None:
        return findings, scanned
    advisories = load_advisories()
    if not readings and marker is not None:
        findings.append(_not_read(marker, reasons, project_root, advisories))
        return findings, scanned
    for reading in readings:
        for advisory in advisories:
            why = judge(advisory, reading.base, reading.build)
            if why is None:
                continue
            findings.append(make_finding(
                advisory.rule, shown_path(reading.path, project_root),
                f"LM Studio {reading.text} ({reading.source}). {advisory.id}: {why}",
                reading.line,
            ))
    return findings, scanned


__all__ = ["ADVISORY_RULES", "NOT_READ_RULE", "SUBJECT", "Advisory", "judge", "load_advisories", "parse_version", "scan"]
