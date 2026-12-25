"""AAK-PQC-RUNTIME-001: a declared runtime older than the first release that
prefers post-quantum key exchange by default.

Post-quantum key exchange reaches most agent code by upgrade, not by code: a
runtime or TLS library that puts the hybrid X25519MLKEM768 group first (or
mlkem768x25519-sha256, for SSH) offers it to every server, and the code above
it changes nothing. What a repository can still hold back is the runtime it
declares. This module reads those declarations and judges each against
`data/pq_tls_defaults.json`, where every runtime's first such release carries
the release notes, changelog, source tree or package archive it was read from:

* Node.js, whose official builds bundle OpenSSL 3.5 from 22.20.0 and 24.5.0 and
  on every line from 25: `FROM node:<tag>`, `.nvmrc`, `.node-version`,
  `.tool-versions` and the lowest release `engines.node` admits;
* Go from 1.24, through `FROM golang:<tag>`: the image builds with the toolchain
  its tag names, so the tag decides (Go 1.23 offers only a pre-standard draft);
* the system OpenSSL of `python:<tag>` images on a Debian suffix older than
  trixie, and of `debian:` below 13 and `ubuntu:` below 25.10 base images;
* Java from JEP 527 (27, and the backport in 25.0.5; none other has shipped), through
  `FROM eclipse-temurin:<tag>` and `FROM openjdk:<tag>`;
* rustls below 0.23.27 in Cargo.lock (0.23.22 to 0.23.26 offer the hybrid last);
* paramiko below 5.1.0, or 5.1.0 and later beside a cryptography below 48.0.0,
  in uv.lock, poetry.lock and Pipfile.lock, and as exact pins in
  requirements*.txt, pyproject.toml and Pipfile.

A floating tag is judged by what it floats over: `node:22` resolves inside a
line that has crossed and is not reported, `node:20` names a line that never
did and is. The finding says a runtime "likely offers only classical key
exchange", never what a connection negotiates: that takes the peer too, and no
file shows it. It reads no MCP launcher path, as `runtime_advisories` does: that
arm would report configs the benchmark crawl holds, so it is a stated limit.

`crypto_assets()` returns each declaration judged here as a TLS (or SSH)
protocol asset whose properties carry the runtime, its version and the verdict,
from the same parse `scan()` reports from.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Iterator

from agent_audit_kit.models import Finding

from ._crypto_assets import CryptoAsset
from ._dependency_pins import read_manifest, read_text
from ._helpers import CONFIG_MAX_BYTES, kept_dirs, loads_json, make_finding, read_text_capped, relative_posix
from ._manifest_deps import MAX_LOCKFILE_BYTES
from .malicious_releases import exact_pin
from .mcp_cve_pins_2026_07 import _lockfile_raw_entries
from .runtime_advisories import _OFFICIAL_PREFIXES, _engines_declared, _expand, parse_version, split_image
from .startup_hooks import _dockerfile_kind, _words, instructions

RULE_ID = "AAK-PQC-RUNTIME-001"
SOURCE = "pq_runtime"
DATA_FILE: Path = Path(__file__).resolve().parent.parent / "data" / "pq_tls_defaults.json"

Version = tuple[int, ...]


# ---- the data file ----------------------------------------------------------------------


@dataclass(frozen=True)
class _Tier:
    """Releases from `since` up to the line's `first` that offer the hybrid, but not first."""

    since: Version
    has: str
    consequence: str


@dataclass(frozen=True)
class _Row:
    """One release line: its first release with the hybrid first, or None."""

    first: Version | None
    first_text: str | None
    has: str
    consequence: str
    fix: str
    tiers: tuple[_Tier, ...] = ()


@dataclass(frozen=True)
class _Subject:
    key: str
    display: str
    protocol: str
    width: int                  # how many numbers name a line (Node.js 1, Go 2)
    first_means: str
    codenames: dict[str, Version]
    lines: dict[Version, _Row]
    older: _Row                 # an unlisted line below the newest listed one
    newer: _Row                 # an unlisted line above it: has it from its first release
    requires: tuple[str, Version, str, str] | None = None  # name, first, has, fix


def _ver(text: str) -> Version:
    version = parse_version(text)
    if version is None:
        raise ValueError(f"{DATA_FILE.name}: not a version: {text!r}")
    return version


def _row(raw: dict[str, Any], consequence: str) -> _Row:
    first = raw.get("first")
    tiers = tuple(
        _Tier(_ver(str(t["from"])), str(t["has"]), str(t["consequence"]))
        for t in raw.get("tiers") or ()
    )
    return _Row(
        None if first in (None, "line") else _ver(str(first)),
        None if first is None else str(first),
        str(raw.get("has", "")),
        str(raw.get("consequence", consequence)),
        str(raw.get("fix", "")),
        tiers,
    )


def _subject(key: str, raw: dict[str, Any]) -> _Subject:
    consequence = str(raw["consequence"])
    requires = raw.get("requires")
    return _Subject(
        key, str(raw["display"]), str(raw["protocol"]), int(raw["width"]), str(raw["first_means"]),
        {name: _ver(value) for name, value in (raw.get("codenames") or {}).items()},
        {_ver(line): _row(row, consequence) for line, row in raw["lines"].items()},
        _row(raw["older"], consequence), _row(raw["newer"], consequence),
        None if requires is None else (
            str(requires["name"]), _ver(str(requires["first"])), str(requires["has"]), str(requires["fix"])),
    )


@lru_cache(maxsize=1)
def subjects() -> dict[str, _Subject]:
    """The bundled data file, parsed once."""
    data = loads_json(read_text_capped(DATA_FILE, 1_000_000), DATA_FILE)
    return {key: _subject(key, raw) for key, raw in data["subjects"].items()}


# ---- judging -------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Verdict:
    older: bool       # below the first release with the hybrid first: reported
    row: _Row
    has: str
    consequence: str


def _below(version: Version, first: Version) -> bool:
    """Is every release `version` names below `first`? A prefix (`22`, `22.19`)
    names every release that starts with it."""
    if len(version) < len(first):
        return version < first[:len(version)]
    n = len(version)
    return version < first + (0,) * (n - len(first))


def judge(subject: _Subject, version: Version) -> _Verdict:
    """A release, or a prefix that floats over the releases it names. A prefix
    shorter than a line floats over every line, to the newest, which has it."""
    if len(version) < subject.width:
        return _Verdict(False, subject.newer, "", "")
    line = version[:subject.width]
    row = subject.lines.get(line)
    if row is None:
        if line > max(subject.lines):
            return _Verdict(False, subject.newer, "", "")
        row = subject.older
    if row.first is not None and not _below(version, row.first):
        return _Verdict(False, row, "", "")
    tier = next((t for t in reversed(row.tiers) if not _below(version, t.since)), None)
    if tier is not None:
        return _Verdict(True, row, tier.has, tier.consequence)
    return _Verdict(True, row, row.has, row.consequence)


def _version_text(subject: _Subject, version: Version) -> str:
    if not version:
        return "newest release"
    if subject.key == "ubuntu":
        return f"{version[0]}.{version[1]:02d}" if len(version) > 1 else str(version[0])
    dotted = ".".join(str(n) for n in version)
    if subject.key == "debian":
        return dotted
    return dotted + ".x" if len(version) < 3 else dotted


# ---- what a file declares ----------------------------------------------------------------


@dataclass(frozen=True)
class _Item:
    """One judged declaration: a finding when it is older, and a CBOM asset either way."""

    rel: str
    line: int | None
    subject: _Subject
    declared: str             # as written, for the asset
    version: str              # as the evidence names it
    verdict: _Verdict
    evidence: str
    requires: str = ""
    runtime: str = ""         # the runtime the asset names, when not the subject judged (python on Debian)


def _sentence(lead: str, name: str, verdict: _Verdict, resolved: bool) -> str:
    """`lead: Node.js 20.11.1 bundles OpenSSL 3.0, so ...` for a declaration, and
    `uv.lock resolves paramiko 3.4.0, which has ..., so ...` for a lockfile."""
    if resolved:
        return f"{lead} {name}, which {verdict.has}, so {verdict.consequence}."
    return f"{lead}: {name} {verdict.has}, so {verdict.consequence}."


def _item(rel: str, line: int | None, subject: _Subject, declared: str, lead: str,
          version: Version, resolved: bool = False, note: str = "") -> _Item:
    verdict = judge(subject, version)
    text = _version_text(subject, version)
    evidence = ""
    if verdict.older:
        evidence = (f"{_sentence(lead, f'{subject.display} {text}', verdict, resolved)} "
                    f"{verdict.row.fix}; {subject.first_means}.")
        if note:
            evidence += f" ({note}.)"
    return _Item(rel, line, subject, declared, text, verdict, evidence)


_NUM_RE = re.compile(r"v?(\d{1,6})(?:\.(\d{1,6}))?(?:\.(\d{1,6}))?(?:\.(\d{1,6}))?(?![\d])")
_NEWEST = frozenset({"latest", "lts", "lts/*", "current", "node", "stable"})


def _numbers(text: str) -> Version | None:
    m = _NUM_RE.match(text)
    return tuple(int(p) for p in m.groups() if p is not None) if m else None


def _node_value(value: str) -> Version | None:
    """A Node.js version as nvm, fnm or asdf read it: `v20.11.1`, `20`, `lts/iron`,
    `lts-iron`, `lts/*`. None for what names no Node.js release (`system`)."""
    low = value.strip().lower()
    if low in _NEWEST:
        return ()
    for prefix in ("lts/", "lts-"):
        if low.startswith(prefix):
            return subjects()["node"].codenames.get(low[len(prefix):])
    return _numbers(low)


# ---- images -------------------------------------------------------------------------------

_IMAGES = {"node": "node", "golang": "golang", "python": "python", "debian": "debian", "ubuntu": "ubuntu",
           "eclipse-temurin": "java", "openjdk": "java"}


def _image(repository: str) -> str | None:
    name = repository.lower()
    for prefix in _OFFICIAL_PREFIXES:
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    return _IMAGES.get(name)


def _tag_version(subject: _Subject, tag: str) -> Version | None:
    """What a tag says about its release; `()` for one that floats to the newest."""
    numbers = _numbers(tag)
    if numbers is not None:
        return numbers
    words = tag.lower().split("-")
    if words[0] in subject.codenames:
        return subject.codenames[words[0]]
    if subject.key == "node" and words[0] == "lts" and len(words) > 1 and words[1] in subject.codenames:
        return subject.codenames[words[1]]
    if subject.key in ("debian", "ubuntu"):
        return () if words[0] == "latest" else None  # `stable`, `oldstable`, `rolling` are not judged
    return ()


def _python_image(rel: str, line: int, shown: str, where: str, tag: str) -> _Item | None:
    """A `python:` image on a Debian suffix: its CPython links that release's OpenSSL."""
    debian = subjects()["debian"]
    release = next((debian.codenames[w] for w in tag.lower().split("-") if w in debian.codenames), None)
    if release is None:
        return None  # no suffix, Alpine or Windows: not judged
    verdict = judge(debian, release)
    text = _version_text(debian, release)
    evidence = ""
    if verdict.older:
        evidence = (f"`{shown}` ({where}): the image's CPython links the system OpenSSL, and Debian {text} "
                    f"{verdict.has}, so it likely offers only classical key exchange. {verdict.row.fix}, as are "
                    "the suffix-less tags of the Python lines Docker Hub builds (3.11 to 3.15 on 5 Dec 2026); "
                    f"{debian.first_means}.")
    return _Item(rel, line, debian, shown, f"Debian {text}", verdict, evidence, runtime="python")


def _dockerfile(path: Path, rel: str, text: str) -> list[_Item]:
    """The `FROM` of each stage, as `runtime_advisories` reads it, for the images above."""
    args: dict[str, str] = {}
    stages: set[str] = set()
    out: list[_Item] = []
    seen_from = False
    for step in instructions(text):
        if step.keyword == "ARG" and not seen_from:
            for word in _words(step.args, path):
                name, eq, value = word.partition("=")
                if eq:
                    args[name] = value
        if step.keyword != "FROM":
            continue
        seen_from = True
        words = [w for w in _words(step.args, path) if not w.startswith("--")]
        if not words:
            continue
        reference = _expand(words[0], args)
        named = len(words) >= 3 and words[1].upper() == "AS"
        if named:
            stages.add(words[2].lower())
        if reference is None or "\0" in reference or reference.lower() in stages:
            continue  # an unresolved ARG, an expansion past any reference, or an earlier stage
        repository, tag, digest = split_image(reference)
        key = _image(repository)
        if key is None or (tag is None and digest is not None):
            continue  # another publisher's image, or one pinned by digest alone
        where = f"base image of stage `{words[2]}`" if named else "base image"
        out.extend(_from_item(rel, step.line, f"FROM {words[0]}", where, key, tag or "latest"))
    return out


def _from_item(rel: str, line: int, shown: str, where: str, key: str, tag: str) -> list[_Item]:
    if key == "python":
        item = _python_image(rel, line, shown, where, tag)
        return [] if item is None else [item]
    subject = subjects()[key]
    version = _tag_version(subject, tag)
    if version is None:
        return []
    return [_item(rel, line, subject, shown, f"`{shown}` ({where})", version)]


# ---- Node.js version files and engines ---------------------------------------------------

_TOOL_NAMES = frozenset({"nodejs", "node"})


def _version_file(name: str, rel: str, text: str) -> list[_Item]:
    node = subjects()["node"]
    values: list[tuple[int, str, str]] = []  # line, value, where
    if name in (".nvmrc", ".node-version"):
        for number, raw in enumerate(text.splitlines(), 1):
            value = raw.split("#", 1)[0].strip()
            if value:
                values.append((number, value, name))
                break  # nvm and fnm read the first line only
    else:
        for number, raw in enumerate(text.splitlines(), 1):
            words = raw.split("#", 1)[0].split()
            if len(words) >= 2 and words[0] in _TOOL_NAMES:
                values.extend((number, value, f".tool-versions ({words[0]})") for value in dict.fromkeys(words[1:]))
    out = []
    for number, value, where in values:
        version = _node_value(value)
        if version is not None:
            out.append(_item(rel, number, node, value, f"`{value}` ({where})", version))
    return out


def _engines(path: Path, rel: str, text: str) -> list[_Item]:
    node = subjects()["node"]
    return [_item(rel, d.line_no, node, d.shown, f"`{d.shown}` ({d.where})", d.version, note=d.note)
            for d in _engines_declared(path, text) if d.version is not None]


# ---- libraries: rustls in Cargo.lock, paramiko in Python lockfiles and pins --------------

_PY_LOCKS = frozenset({"uv.lock", "poetry.lock", "pipfile.lock"})
_PY_PINS = frozenset({"pyproject.toml", "pipfile"})


def _canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _first_entries(rows: Iterable[tuple[int, str]]) -> list[tuple[int, str]]:
    """One (line, version) per release a lockfile resolves, at its first entry."""
    seen: dict[str, int] = {}
    for line, raw in rows:
        seen.setdefault(raw, line)
    return [(line, raw) for raw, line in seen.items()]


def _cargo(rel: str, name: str, text: str) -> list[_Item]:
    rustls = subjects()["rustls"]
    out = []
    for line, raw in _first_entries(_lockfile_raw_entries(text, "cargo.lock", {"rustls"}).get("rustls", ())):
        version = parse_version(raw)
        if version is not None:
            out.append(_item(rel, line, rustls, f"{name}: rustls {raw}", f"{name} resolves", version, resolved=True))
    return out


@dataclass(frozen=True)
class _Pinned:
    """One release a Python lockfile resolves or a manifest pins exactly."""

    line: int | None
    raw: str
    declared: str     # as written, for the asset
    lead: str         # "uv.lock resolves", "requirements.txt pins"


def _paramiko(rel: str, found: dict[str, list[_Pinned]]) -> list[_Item]:
    """paramiko releases, each judged alone and, from 5.1.0, beside the file's cryptography."""
    paramiko = subjects()["paramiko"]
    if paramiko.requires is None:
        return []
    req_name, req_first, req_has, req_fix = paramiko.requires
    crypto = [v for pin in found.get(req_name, ()) if (v := parse_version(pin.raw)) is not None]
    # Judged once for the file, not once per paramiko release it names.
    crypto_old = bool(crypto) and all(_below(c, req_first) for c in crypto)
    named = list(dict.fromkeys(".".join(map(str, c)) for c in crypto))
    shown = ", ".join(named[:3]) + (f" and {len(named) - 3} more" if len(named) > 3 else "")
    out = []
    for pin in found.get("paramiko", ()):
        version = parse_version(pin.raw)
        if version is None:
            continue
        item = _item(rel, pin.line, paramiko, pin.declared, pin.lead, version, resolved=True)
        if not item.verdict.older and crypto_old:
            item = _Item(rel, pin.line, paramiko, pin.declared, item.version, _Verdict(True, item.verdict.row, "", ""),
                         f"{pin.lead} paramiko {item.version} with {req_name} {shown}, {req_has}, so it likely "
                         f"offers only classical SSH key exchange. {req_fix}, and paramiko offers "
                         "mlkem768x25519-sha256 only when cryptography exposes ML-KEM.",
                         requires=f"{req_name} {shown}")
        out.append(item)
    return out


def _py_lock(rel: str, name: str, reader: str, text: str) -> list[_Item]:
    entries = _lockfile_raw_entries(text, reader, {"paramiko", "cryptography"})
    found = {key: [_Pinned(line, raw, f"{name}: {key} {raw}", f"{name} resolves") for line, raw in _first_entries(rows)]
             for key, rows in entries.items()}
    return _paramiko(rel, found)


def _py_pins(path: Path, rel: str) -> list[_Item]:
    manifest = read_manifest(path)
    if manifest is None:
        return []
    found: dict[str, list[_Pinned]] = {}
    for declaration in manifest.declarations:
        key = _canon(declaration.name)
        if declaration.ecosystem != "py" or key not in ("paramiko", "cryptography"):
            continue
        pinned = exact_pin(declaration)
        if pinned:
            found.setdefault(key, []).append(
                _Pinned(manifest.line_of(declaration), pinned, declaration.text, f"{path.name} pins"))
    return _paramiko(rel, found)


# ---- the walk ---------------------------------------------------------------------------

_VERSION_FILES = frozenset({".nvmrc", ".node-version", ".tool-versions"})


def _is_pin_manifest(name: str) -> bool:
    low = name.lower()
    return low in _PY_PINS or (low.startswith("requirements") and low.endswith(".txt"))


def _files(project_root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for name in sorted(filenames):
            low = name.lower()
            if (_dockerfile_kind(name) or name in _VERSION_FILES or low in ("package.json", "cargo.lock")
                    or low in _PY_LOCKS or _is_pin_manifest(name)):
                yield Path(dirpath) / name


def _read(path: Path, rel: str) -> list[_Item] | None:
    """The judged declarations of one file; None when it was not read."""
    low = path.name.lower()
    if _is_pin_manifest(path.name):
        return _py_pins(path, rel)
    if low in _PY_LOCKS or low == "cargo.lock":
        text = read_text(path, MAX_LOCKFILE_BYTES)
        if text is None:
            return None
        return _cargo(rel, path.name, text) if low == "cargo.lock" else _py_lock(rel, path.name, low, text)
    try:
        text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
    except OSError:
        return None
    if _dockerfile_kind(path.name):
        return _dockerfile(path, rel, text)
    if low == "package.json":
        return _engines(path, rel, text)
    return _version_file(path.name, rel, text)


def _collect(project_root: Path) -> tuple[list[_Item], set[str]]:
    """Every declaration judged, in walk order, and the files read: the one parse
    `scan()` and `crypto_assets()` share."""
    items: list[_Item] = []
    scanned: set[str] = set()
    for path in _files(project_root):
        rel = relative_posix(path, project_root)
        found = _read(path, rel)
        if found is None:
            continue
        scanned.add(rel)
        items.extend(found)
    return items, scanned


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report declared runtimes older than the first release that prefers
    post-quantum key exchange by default.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    items, scanned = _collect(project_root)
    findings = [make_finding(RULE_ID, item.rel, item.evidence, item.line) for item in items if item.verdict.older]
    return findings, scanned


def crypto_assets(project_root: Path) -> list[CryptoAsset]:
    """Each judged declaration as a TLS (or SSH) protocol asset, sorted by path,
    line and name. A runtime is not a cryptographic algorithm: its facts go in
    the properties, which the CBOM carries as `aak:<name>` beside the protocol, and
    `symbol` names the `FROM` line, version-file value or lockfile entry."""
    items, _ = _collect(project_root)
    assets = []
    for item in items:
        verdict = item.verdict
        row = verdict.row
        if row.first_text not in (None, "line"):
            first = str(row.first_text)
        else:
            first = "none on this line" if row.first is None and verdict.older else "the line's first release"
        properties = [
            ("pqDefaultKeyExchange", "below-first-release" if verdict.older else "at-or-after-first-release"),
            ("pqFirstRelease", first),
            ("runtime", item.runtime or item.subject.key),
            ("runtimeVersion", item.version),
            ("symbol", item.declared),
        ]
        if item.requires:
            properties.append(("pqRequiresBelowFirstRelease", item.requires))
        assets.append(CryptoAsset("protocol", item.subject.protocol, item.rel, item.line, SOURCE,
                                  properties=tuple(sorted(properties))))
    return sorted(assets, key=lambda a: (a.path, a.line or 0, a.name, a.properties))


__all__ = ["scan", "crypto_assets", "judge", "subjects"]
