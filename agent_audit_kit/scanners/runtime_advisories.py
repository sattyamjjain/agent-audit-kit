"""Runtime advisories: a declared language runtime, tool or bundled codec, below its fix.

Two critical runtime flaws landed in one week and nothing in AAK read a runtime
version. PHP2Shell (CVE-2026-109618, CVE-2026-109619, fixed in PHP 8.2.35,
8.3.36, 8.4.27 and 8.5.12, in CISA KEV from 26 Oct 2026) is in the interpreter
an MCP server's PHP backend runs on, and CVE-2026-111497, an out-of-bounds write
in Google's Brotli decoder, is in the copy Node.js bundles (fixed in 22.23.4,
24.22.1 and 26.12.1, no other line) and in the Brotli and brotlicffi wheels on
PyPI (fixed in 1.2.1 and 1.2.1.0). A dependency pin never sees either: the
version that matters is the runtime the image, the version file or the MCP
launcher names. This module reads those against a bundled advisory file
(`data/runtime_advisories.json`, or a copy at `runtime_advisories.json` in
`AAK_HOME`, `~/.agent-audit-kit/` by default, read first, as `vuln_db` reads its
cache). A scan never fetches it.

* AAK-RUNTIME-ADV-001: a declared runtime below the fixed release on its line,
  or on a line no fixed release exists for (an end-of-life line).
* AAK-RUNTIME-ADV-002 (INFO): a runtime named by a floating tag (`node:24`,
  `php:8`, `latest`, a managed runtime such as App Engine's `nodejs22`) on a line
  that has a fix: whether it already runs the fix cannot be told from the file.
* AAK-RUNTIME-ADV-003: a lockfile, or an exact pin in a manifest, that puts a
  library bundling an affected codec (Brotli, brotlicffi) below its fixed release.
* AAK-RUNTIME-ADV-004: a declared uv or pnpm release below its fixed release. Its
  severity is the advisory's unless a setting the flaw depends on says otherwise:
  uv's bundled-root flaw (CVE-2026-119327) is MEDIUM where uv is set to trust the
  platform's or a named certificate store, and pnpm's global-virtual-store escape
  (CVE-2026-145650) is HIGH where the global virtual store is turned on and MEDIUM
  where it is not (`_Settings`).

What it reads, outside `SKIP_DIRS`:

* the `FROM` of every Dockerfile and Containerfile naming an official `node`,
  `php` or `python` image, through `startup_hooks`' Dockerfile reader, with
  global `ARG` defaults filled in;
* `.nvmrc`, `.node-version`, `.python-version` and `.tool-versions`;
* `engines.node` in package.json, judged at the lowest version the range admits:
  at the advisory's severity where it reaches every release the range admits,
  and LOW where the range also admits one that carries the fix (a floor that
  admits affected releases, not a runtime the project runs);
* `runtime:` in App Engine `app.yaml` and Serverless `serverless.yml`;
* MCP configs whose `command` (or an argument) is a runtime under a versioned
  install path: nvm, asdf, mise, Volta, fnm, n, pyenv and Homebrew's Cellar;
* uv.lock, poetry.lock, Pipfile.lock, package-lock.json, pnpm-lock.yaml and
  yarn.lock, and exact pins in requirements*.txt, pyproject.toml and Pipfile,
  for the libraries an advisory names (`pypi:<name>`, `npm:<name>`);
* for uv: `uv` in `.tool-versions` and in `[tools]` of mise.toml and .mise.toml,
  `required-version` in uv.toml and pyproject.toml's `[tool.uv]` (at the lowest
  release it admits), the `ghcr.io/astral-sh/uv` image a Dockerfile `FROM`,
  `COPY --from` or `RUN --mount=from=` names, `pip install uv==X` in a `RUN`, uv's
  installer script (`astral.sh/uv/X.Y.Z/install.sh`) in a `RUN` or `ADD`, and the
  `version` of an `astral-sh/setup-uv` step in a GitHub Actions workflow. An exact
  `uv==X` pin in requirements, pyproject or a lockfile is the advisory feed's
  (AAK-KNOWN-VULN-001, after `aak update`), so the advisory's subject is `uv`,
  never `pypi:uv`, and AAK-RUNTIME-ADV-003 does not read it;
* for pnpm: `packageManager`, `engines.pnpm` and a pnpm
  `devEngines.packageManager` (each range at its lowest admitted release) and
  `volta.pnpm` in package.json, `pnpm` in `.tool-versions` and mise.toml, and
  the `version` of a `pnpm/action-setup` step.
"""

from __future__ import annotations

import dataclasses
import os
import re
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

import yaml

from agent_audit_kit.discovery import is_mcp_server_config
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.paths import aak_home

from ._dependency_pins import read_manifest, read_text
from ._helpers import (
    CONFIG_MAX_BYTES,
    find_line_number,
    find_line_numbers,
    iter_mcp_servers,
    kept_dirs,
    load_yaml,
    loads_json,
    loads_jsonc,
    loads_toml,
    make_finding,
    read_text_capped,
)
from ._manifest_deps import MAX_LOCKFILE_BYTES
from ._versions import parse_range
from .malicious_releases import exact_pin
from .mcp_cve_pins_2026_07 import _lockfile_raw_entries
from .startup_hooks import (
    _COMMAND_SPLIT_RE,
    _dockerfile_kind,
    _env_pairs,
    _Instruction,
    _words,
    instructions,
    split_words,
)

_ADV_001, _ADV_002, _ADV_003 = "AAK-RUNTIME-ADV-001", "AAK-RUNTIME-ADV-002", "AAK-RUNTIME-ADV-003"
_ADV_004 = "AAK-RUNTIME-ADV-004"

BUNDLED: Path = Path(__file__).resolve().parent.parent / "data" / "runtime_advisories.json"
FILE_NAME = "runtime_advisories.json"
_RUNTIMES = ("node", "php", "python")
_TOOLS = ("uv", "pnpm")  # reported by AAK-RUNTIME-ADV-004, not -001
_DISPLAY = {"node": "Node.js", "php": "PHP", "python": "Python", "uv": "uv", "pnpm": "pnpm"}


def cache_path() -> Path:
    """A local copy of the advisory file, read before the bundled one: in
    `paths.aak_home()`, where `aak update --import` installs one."""
    return aak_home() / FILE_NAME


# ---- versions and lines -------------------------------------------------------------

Version = tuple[int, ...]
_VERSION_RE = re.compile(r"v?(\d{1,6}(?:\.\d{1,6}){0,3})")


def parse_version(text: str) -> Version | None:
    """The dotted numbers a version text opens with (`v24.22.0-slim` is 24.22.0)."""
    m = _VERSION_RE.match(text.strip())
    return tuple(int(p) for p in m.group(1).split(".")) if m else None


def _pad(v: Version, n: int) -> Version:
    return v + (0,) * (n - len(v))


def _lt(a: Version, b: Version) -> bool:
    n = max(len(a), len(b))
    return _pad(a, n) < _pad(b, n)


def _line_width(subject: str) -> int:
    """How many numbers name a release line: Node.js and pnpm lines are majors
    (24, 12), PHP, Python, uv and the libraries major.minor (8.4, 0.13, 1.2).
    uv is still on 0.x, where each minor is a line of its own."""
    return 1 if subject in ("node", "pnpm") else 2


def line_key(subject: str, version: Version) -> str | None:
    width = _line_width(subject)
    return ".".join(str(n) for n in version[:width]) if len(version) >= width else None


def _dotted(v: Version) -> str:
    return ".".join(str(n) for n in v)


# ---- the advisory file -----------------------------------------------------------------


@dataclass(frozen=True)
class Advisory:
    id: str
    aliases: tuple[str, ...]
    subject: str
    title: str
    fixed_by_line: dict[str, str]
    unfixed_lines_affected: bool
    affected_from: str | None
    affected_from_by_line: dict[str, str]
    kev_added: str | None
    kev_due: str | None
    severity: Severity
    url: str

    @property
    def label(self) -> str:
        kev = (
            f"; CISA KEV, added {self.kev_added}" + (f", due {self.kev_due}" if self.kev_due else "")
            if self.kev_added else ""
        )
        # A GHSA-keyed entry names its CVE too, so the evidence carries the id
        # an NVD reader and `known_vulns.evidence_cves` look for.
        cve = next((a for a in self.aliases if a.startswith("CVE-")), "") if self.id.startswith("GHSA-") else ""
        title = f"{cve}; {self.title}" if cve else self.title
        return f"{self.id} ({title}{kev})"


@dataclass(frozen=True)
class Advisories:
    generated_at: str
    source: str
    origin: str
    by_subject: dict[str, tuple[Advisory, ...]]
    eol: dict[str, dict[str, str]]
    eol_source: dict[str, tuple[str, str]]

    def summary(self) -> dict[str, str]:
        return {"generatedAt": self.generated_at, "source": self.source, "origin": self.origin}

    def eol_note(self, subject: str, line: str) -> str:
        date = self.eol.get(subject, {}).get(line)
        if date is None:
            return ""
        url, read_at = self.eol_source.get(subject, ("endoflife.date", ""))
        return f"; the {line} line reached end of life on {date} ({url}, read {read_at})"


def _strings(value: object) -> tuple[str, ...]:
    return tuple(v for v in value if isinstance(v, str)) if isinstance(value, list) else ()


def _str_map(value: object) -> dict[str, str]:
    return {str(k): v for k, v in value.items() if isinstance(v, str)} if isinstance(value, dict) else {}


def parse_advisories(data: object, origin: str) -> Advisories:
    """The advisory file, parsed; ValueError when it is not one."""
    if not isinstance(data, dict) or not isinstance(data.get("advisories"), list):
        raise ValueError("no `advisories` list")
    by_subject: dict[str, list[Advisory]] = {}
    for raw in data["advisories"]:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not isinstance(raw.get("subject"), str):
            continue
        try:
            severity = Severity[str(raw.get("severity", "HIGH")).upper()]
        except KeyError:
            continue
        if raw.get("kev_added"):
            severity = Severity.CRITICAL
        advisory = Advisory(
            id=raw["id"],
            aliases=_strings(raw.get("aliases")),
            subject=raw["subject"],
            title=str(raw.get("title") or raw["id"]),
            fixed_by_line=_str_map(raw.get("fixed_by_line")),
            unfixed_lines_affected=raw.get("unfixed_lines_affected") is True,
            affected_from=raw.get("affected_from") if isinstance(raw.get("affected_from"), str) else None,
            affected_from_by_line=_str_map(raw.get("affected_from_by_line")),
            kev_added=raw.get("kev_added") if isinstance(raw.get("kev_added"), str) else None,
            kev_due=raw.get("kev_due") if isinstance(raw.get("kev_due"), str) else None,
            severity=severity,
            url=str(raw.get("url") or ""),
        )
        by_subject.setdefault(_subject_key(advisory.subject), []).append(advisory)
    eol: dict[str, dict[str, str]] = {}
    eol_source: dict[str, tuple[str, str]] = {}
    for subject, table in (data.get("eol") or {}).items():
        if isinstance(table, dict):
            eol[subject] = _str_map(table.get("lines"))
            eol_source[subject] = (str(table.get("url") or ""), str(table.get("read_at") or ""))
    return Advisories(
        generated_at=str(data.get("generated_at") or ""),
        source=str(data.get("source") or ""),
        origin=origin,
        by_subject={k: tuple(v) for k, v in by_subject.items()},
        eol=eol,
        eol_source=eol_source,
    )


def _subject_key(subject: str) -> str:
    """`pypi:Brotli` and `pypi:brotli` are one subject: PyPI names compare PEP 503."""
    if subject.startswith("pypi:"):
        return "pypi:" + re.sub(r"[-_.]+", "-", subject[5:]).lower()
    if subject.startswith("npm:"):
        return "npm:" + subject[4:].lower()
    return subject


_LOADED: dict[tuple[str, int, int], Advisories] = {}


def _load(path: Path, origin: str) -> Advisories:
    st = path.stat()
    key = (str(path), st.st_mtime_ns, st.st_size)
    if key not in _LOADED:
        text = read_text_capped(path, 8_000_000)
        _LOADED.clear()
        _LOADED[key] = parse_advisories(loads_json(text, path), origin)
    return _LOADED[key]


def load_advisories() -> Advisories:
    """The local copy when it exists and parses, else the bundled file."""
    cached = cache_path()
    if cached.is_file():
        try:
            return _load(cached, "cached")
        except (OSError, ValueError):
            pass
    return _load(BUNDLED, "bundled")


def advisories_summary() -> dict[str, str]:
    """`Advisories.summary()` for the file a scan reads."""
    return load_advisories().summary()


# ---- judging a version or a line ---------------------------------------------------------


@dataclass(frozen=True)
class Verdict:
    advisory: Advisory
    fixed: str | None  # the fixed release on the line, or None: the line has none


def _above_fixes(subject: str, line: str, advisory: Advisory) -> bool:
    """Is `line` newer than every line the advisory fixed? Such a line was
    released after the fix and is taken to carry it."""
    newest = max((parse_version(k) or () for k in advisory.fixed_by_line), default=())
    here = parse_version(line) or ()
    return bool(newest) and _lt(newest, here)


def judge(advisory: Advisory, subject: str, version: Version) -> Verdict | None:
    """Does a runtime or library at `version` carry the advisory's flaw?"""
    line = line_key(subject, version)
    if line is None:
        return None
    low = advisory.affected_from_by_line.get(line, advisory.affected_from)
    low_v = parse_version(low) if low else None
    if low_v is not None and _lt(version, low_v):
        return None
    fixed = advisory.fixed_by_line.get(line)
    if fixed is not None:
        fixed_v = parse_version(fixed)
        return Verdict(advisory, fixed) if fixed_v is not None and _lt(version, fixed_v) else None
    if not advisory.unfixed_lines_affected or _above_fixes(subject, line, advisory):
        return None
    return Verdict(advisory, None)


def judge_line(advisory: Advisory, subject: str, line: str) -> Verdict | None | str:
    """A declaration that names only a line (`node:20`, `nodejs20.x`, `php:8.1`).

    A line with a fixed release floats onto it or not, which a file cannot say:
    "floating". A line with no fixed release is affected whatever its patch,
    unless it is wholly below where the flaw arrived or newer than every fix.
    """
    if line in advisory.fixed_by_line:
        return "floating"
    if not advisory.unfixed_lines_affected or _above_fixes(subject, line, advisory):
        return None
    here = parse_version(line) or ()
    low = advisory.affected_from_by_line.get(line, advisory.affected_from)
    low_v = parse_version(low) if low else None
    if low_v is not None and _lt(here, _pad(low_v[: len(here)], len(here))):
        return None  # the whole line predates the flaw
    return Verdict(advisory, None)


# ---- declarations ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Declared:
    """One place a file names a runtime: a full version, a line, or nothing to go on."""

    subject: str
    shown: str              # the text as written, for the evidence
    where: str              # how it is used ("FROM", ".nvmrc", "engines.node", ...)
    line_no: int | None
    version: Version | None = None   # a full release
    line: str | None = None          # only a release line
    managed: bool = False            # a platform picks the patch (App Engine, Lambda)
    note: str = ""                   # appended to the evidence
    advice: str = ""                 # what to pin, where "a full version or a digest" is wrong
    env: tuple[tuple[str, str], ...] = ()  # the settings `_ENV_KEYS` names, as the file sets them
    folder: Path | None = None       # where the tool's own config files are looked for
    floor: Version | None = None     # a range resolved to its newest match: the oldest it admits
    ceiling: Version | None = None   # and the release its spans stop below
    # Every `[lo, hi)` span of a range judged at its lowest release (`engines.node`):
    # an advisory keeps its severity only where it reaches them all (`_floor_finding`).
    spans: tuple[tuple[Version, Version], ...] = ()


_OFFICIAL_PREFIXES = (
    "docker.io/library/", "index.docker.io/library/", "registry-1.docker.io/library/",
    "docker.io/", "index.docker.io/", "library/", "mirror.gcr.io/library/",
    "public.ecr.aws/docker/library/",
)
_ARG_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
# Past this an expansion is no image reference (a repository name is at most 255
# characters, a tag 128): `FROM ${X}${X}...` of an ARG as long, in a 100 KB file, took
# 800 MB and would have reached tens of gigabytes at the 1 MB cap.
_MAX_REFERENCE = 1024


def _expand(word: str, args: dict[str, str]) -> str | None:
    """`word` with the global ARG defaults filled in, or None when one is unset or
    the result runs past `_MAX_REFERENCE` characters."""
    pieces: list[str] = []
    size = last = 0
    for m in _ARG_RE.finditer(word):
        value = args.get(m.group(1) or m.group(2))
        if value is None:
            return None
        size += m.start() - last + len(value)
        if size > _MAX_REFERENCE:
            return None
        pieces += (word[last:m.start()], value)
        last = m.end()
    if size + len(word) - last > _MAX_REFERENCE:
        return None
    pieces.append(word[last:])
    return "".join(pieces)
_TAG_RE = re.compile(r"^v?(\d{1,6})(?:\.(\d{1,6}))?(?:\.(\d{1,6}))?(?![\d])")


def _official(repository: str) -> str | None:
    name = repository.lower()
    for prefix in _OFFICIAL_PREFIXES:
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    return name if name in _RUNTIMES else None


def split_image(reference: str) -> tuple[str, str | None, str | None]:
    """(repository, tag, digest) of an image reference."""
    digest = None
    if "@" in reference:
        reference, digest = reference.split("@", 1)
    slash = reference.rfind("/")
    colon = reference.rfind(":")
    if colon > slash:
        return reference[:colon], reference[colon + 1:], digest
    return reference, None, digest


def tag_declared(subject: str, tag: str | None, shown: str, where: str, line_no: int | None) -> Declared:
    """What an image tag says about its runtime's release."""
    m = _TAG_RE.match(tag or "")
    if m is None:
        return Declared(subject, shown, where, line_no)
    parts = tuple(int(p) for p in m.groups() if p is not None)
    if len(parts) == 3:
        return Declared(subject, shown, where, line_no, version=parts)
    line = line_key(subject, parts)
    return Declared(subject, shown, where, line_no, line=line)


def _dockerfile_declared(path: Path, text: str) -> list[Declared]:
    """What a Dockerfile's instructions declare: the official runtime image a `FROM`
    names, and the uv release its `FROM`, `COPY --from`, `RUN --mount=from=` or
    `RUN pip install uv==X` puts in the image, each uv one with its stage's
    certificate settings (`_ENV_KEYS`)."""
    steps = instructions(text)
    args: dict[str, str] = {}
    stages: dict[str, int] = {}      # stage name -> its index in `envs`
    envs: list[dict[str, str]] = []  # the `_ENV_KEYS` each stage sets, an earlier stage's inherited
    out: list[tuple[Declared, int]] = []
    for step in steps:
        if step.keyword == "ARG" and not envs:
            for word in _words(step.args, path):
                name, eq, value = word.partition("=")
                if eq:
                    args[name] = value
        elif step.keyword == "FROM":
            _from_step(path, step, args, stages, envs, out)
        elif not envs:
            continue  # nothing before the first FROM but ARG and parser directives
        elif step.keyword == "ENV":
            envs[-1].update((k, v) for k, v in _env_pairs(step.args, path) if k in _ENV_KEYS)
        elif step.keyword in ("COPY", "RUN", "ADD"):
            out.extend((d, len(envs) - 1) for d in _uv_step_declared(path, step, args, stages))
    folder = path.parent
    return [dataclasses.replace(d, env=tuple(sorted(envs[i].items())), folder=folder) if d.subject in _TOOLS else d
            for d, i in out]


def _from_step(path: Path, step: _Instruction, args: dict[str, str], stages: dict[str, int],
               envs: list[dict[str, str]], out: list[tuple[Declared, int]]) -> None:
    words = [w for w in _words(step.args, path) if not w.startswith("--")]
    reference = _expand(words[0], args) if words else None
    parent = stages.get(reference.lower()) if reference is not None else None
    envs.append(dict(envs[parent]) if parent is not None else {})
    named = len(words) >= 3 and words[1].upper() == "AS"
    if named:
        stages[words[2].lower()] = len(envs) - 1
    if reference is None or "\0" in reference or reference.lower() in stages:
        return  # no image, an unresolved ARG, an expansion past any reference, or a stage
    repository, tag, digest = split_image(reference)
    subject = _official(repository) or _tool_image(repository)
    if subject is None:
        return
    if tag is None and digest is not None:
        return  # pinned by digest alone: nothing to judge, nothing floating
    if subject == "uv" and _UNRELEASED_TAG_RE.match(tag or ""):
        return  # a build of one commit (`sha-<hex>`), not a release channel
    stage = f"base image of stage `{words[2]}`" if named else "base image"
    out.append((tag_declared(subject, tag, f"FROM {words[0]}", stage, step.line), len(envs) - 1))


_TOOL_NAMES = {"nodejs": "node", "node": "node", "php": "php", "python": "python", "uv": "uv", "pnpm": "pnpm"}
_PIN_A_RELEASE = "pin a full release"
_FLOATING_WORDS = frozenset({"latest", "lts", "stable", "current", "node", "lts/*"})


def _version_file_declared(name: str, text: str) -> list[Declared]:
    out: list[Declared] = []
    if name in (".nvmrc", ".node-version", ".python-version"):
        subject = "python" if name == ".python-version" else "node"
        for number, raw in enumerate(text.splitlines(), 1):
            value = raw.split("#", 1)[0].strip()
            if not value:
                continue
            out.append(_value_declared(subject, value, name, number))
            if name != ".python-version":
                break  # nvm and fnm read the first line only
    elif name == ".tool-versions":
        for number, raw in enumerate(text.splitlines(), 1):
            words = raw.split("#", 1)[0].split()
            if len(words) < 2 or words[0] not in _TOOL_NAMES:
                continue
            subject = _TOOL_NAMES[words[0]]
            advice = _PIN_A_RELEASE if subject in _TOOLS else ""
            for value in dict.fromkeys(words[1:]):
                out.append(_value_declared(subject, value, f".tool-versions ({words[0]})", number, advice))
    return [d for d in out if d is not None]


def _value_declared(subject: str, value: str, where: str, line_no: int | None, advice: str = "") -> Declared:
    shown = value
    if value.lower() in _FLOATING_WORDS or value.lower().startswith("lts/"):
        return Declared(subject, shown, where, line_no, advice=advice)
    if subject == "python" and not value[:1].isdigit():
        return Declared(subject, shown, where, line_no, note="not CPython")  # pypy3.10, system
    version = parse_version(value)
    if version is None:
        return Declared(subject, shown, where, line_no, note="not judged")
    if len(version) >= 3:
        return Declared(subject, shown, where, line_no, version=version[:3], advice=advice)
    return Declared(subject, shown, where, line_no, line=line_key(subject, version), advice=advice)


def _engines_declared(path: Path, text: str) -> list[Declared]:
    try:
        data = loads_json(text, path)
    except ValueError:
        return []
    engines = data.get("engines") if isinstance(data, dict) else None
    spec = engines.get("node") if isinstance(engines, dict) else None
    if not isinstance(spec, str) or not spec.strip():
        return []
    spans = parse_range(spec, "npm")
    if not spans:
        return []
    lowest = min(lo for lo, _ in spans)
    return [Declared(
        "node", f'"engines": {{"node": "{spec}"}}', "engines.node",
        find_line_number(text, '"engines"'), version=tuple(lowest),
        note=f"the lowest release `{spec}` admits; engines says what the package supports, not what runs",
        spans=tuple(spans),
    )]




def _managed_runtime(value: str) -> tuple[str, str] | None:
    """(subject, line) for a managed runtime name: App Engine `nodejs22`, `php83`,
    `python312`; Lambda/Serverless `nodejs22.x`, `python3.12`."""
    low = value.strip().lower()
    m = re.fullmatch(r"nodejs(\d{1,2})(?:\.x)?", low)
    if m:
        return "node", m.group(1)
    m = re.fullmatch(r"php(\d)(\d{1,2})", low)
    if m:
        return "php", f"{m.group(1)}.{m.group(2)}"
    m = re.fullmatch(r"python(\d)\.?(\d{1,2})", low)
    if m:
        return "python", f"{m.group(1)}.{m.group(2)}"
    return None


def _runtime_key_declared(path: Path, text: str) -> list[Declared]:
    try:
        data = load_yaml(text, path)
    except yaml.YAMLError:
        return []
    values: list[str] = []
    if isinstance(data, dict):
        if isinstance(data.get("runtime"), str):
            values.append(data["runtime"])
        provider = data.get("provider")
        if isinstance(provider, dict) and isinstance(provider.get("runtime"), str):
            values.append(provider["runtime"])
        functions = data.get("functions")
        if isinstance(functions, dict):
            values.extend(f["runtime"] for f in functions.values()
                          if isinstance(f, dict) and isinstance(f.get("runtime"), str))
    managed = [(value, found) for value in dict.fromkeys(values) if (found := _managed_runtime(value))]
    # Every value's line in one pass: a search of the file per value cost 6.4 s for 30,000.
    lines = find_line_numbers(text, (value for value, _ in managed))
    return [Declared(subject, f"runtime: {value}", f"{path.name} runtime", lines.get(value), line=line, managed=True)
            for value, (subject, line) in managed]


# A runtime under a versioned install path, as an MCP config's `command` names it.
_INSTALL_PATHS = tuple(
    (re.compile(pattern), subject)
    for pattern, subject in (
        (r"\.nvm/versions/node/v?(\d+\.\d+\.\d+)/", "node"),
        (r"\.asdf/installs/nodejs/(\d+\.\d+\.\d+)/", "node"),
        (r"\.asdf/installs/php/(\d+\.\d+\.\d+)/", "php"),
        (r"\.asdf/installs/python/(\d+\.\d+\.\d+)/", "python"),
        (r"mise/installs/node(?:js)?/(\d+\.\d+\.\d+)/", "node"),
        (r"mise/installs/php/(\d+\.\d+\.\d+)/", "php"),
        (r"mise/installs/python/(\d+\.\d+\.\d+)/", "python"),
        (r"\.volta/tools/image/node/(\d+\.\d+\.\d+)/", "node"),
        (r"fnm/node-versions/v?(\d+\.\d+\.\d+)/", "node"),
        (r"/n/versions/node/(\d+\.\d+\.\d+)/", "node"),
        (r"\.pyenv/versions/(\d+\.\d+\.\d+)/", "python"),
        (r"Cellar/node(?:@\d+)?/(\d+\.\d+\.\d+)(?:_\d+)?/", "node"),
        (r"Cellar/php(?:@\d+\.\d+)?/(\d+\.\d+\.\d+)(?:_\d+)?/", "php"),
        (r"Cellar/python(?:@\d+\.\d+)?/(\d+\.\d+\.\d+)(?:_\d+)?/", "python"),
    )
)


def _mcp_declared(path: Path, text: str) -> list[Declared]:
    try:
        data = loads_jsonc(text, path)
    except ValueError:
        return []
    hits: list[tuple[str, str, str, re.Match[str]]] = []
    for name, server in iter_mcp_servers(data):
        args = server.get("args")
        words = [server.get("command"), *(args if isinstance(args, list) else ())]
        hit = next(
            ((word, subject, m) for word in words if isinstance(word, str)
             for pattern, subject in _INSTALL_PATHS
             if (m := pattern.search(word.replace("\\", "/")))),
            None,
        )
        if hit is not None:  # one runtime per server: the first versioned path it names
            hits.append((name, *hit))
    lines = find_line_numbers(text, (word for _, word, _, _ in hits))  # one pass, not one search a server
    return [Declared(subject, word, f"MCP server `{name}`", lines.get(word), version=parse_version(m.group(1)))
            for name, word, subject, m in hits]


# ---- tools: uv and pnpm ------------------------------------------------------------------
#
# Each reader below follows the documents of the tool or action it reads: uv's
# Docker and configuration pages and its settings source (0.13.14), setup-uv
# v10.4.2's action.yml and version page, pnpm/action-setup v6.1.1's action.yml,
# and pnpm's settings and global-virtual-store pages, all read on 2026-12-11.

_UV_IMAGE = "ghcr.io/astral-sh/uv"
# Tags on the image that name no release channel: one commit's build, and the first push.
_UNRELEASED_TAG_RE = re.compile(r"sha-[0-9a-f]{7,64}$|initial$", re.IGNORECASE)
# The environment settings an advisory's severity depends on (`_adjust`).
_ENV_KEYS = frozenset({"UV_SYSTEM_CERTS", "UV_NATIVE_TLS", "SSL_CERT_FILE", "SSL_CERT_DIR",
                       "PNPM_CONFIG_VIRTUAL_STORE_TYPE"})
# uv's installer, with or without a release in its path (uv's Docker integration page).
# The host is taken whole: `evilastral.sh` or `cdn.astral.sh` is another host.
_INSTALLER_RE = re.compile(r"(?<![\w.-])astral\.sh/uv/(?:(\d{1,6}\.\d{1,6}\.\d{1,6})/)?install\.(?:sh|ps1)",
                           re.IGNORECASE)
_PIP_NAME_RE = re.compile(r"pip(?:3(?:\.\d{1,3})?)?|pipx")
_UV_PIN_RE = re.compile(r"uv==(\d{1,6}(?:\.\d{1,6}){0,2})", re.IGNORECASE)
_EXACT_RE = re.compile(r"v?\d{1,6}\.\d{1,6}\.\d{1,6}")
_MISE_FILES = frozenset({"mise.toml", ".mise.toml"})
_ACTIONS = {"astral-sh/setup-uv": "uv", "pnpm/action-setup": "pnpm"}
_USES_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?uses:[ \t]*[\"']?(astral-sh/setup-uv|pnpm/action-setup)@",
                      re.IGNORECASE | re.MULTILINE)
_SHOWN_MAX = 200  # characters of an action reference or a version an evidence line quotes
_STEP_WINDOW = 60  # lines after a setup step's `uses:` searched for its `version:` input


def _tool_image(repository: str) -> str | None:
    """`uv` for uv's own image; Docker Hub carries no official uv image."""
    return "uv" if repository.lower() == _UV_IMAGE else None


def _uv_image_declared(word: str, args: dict[str, str], stages: dict[str, int], shown: str, where: str,
                       line_no: int) -> Declared | None:
    reference = _expand(word, args)
    if reference is None or "\0" in reference or reference.lower() in stages:
        return None
    repository, tag, digest = split_image(reference)
    if _tool_image(repository) is None or (tag is None and digest is not None):
        return None
    if _UNRELEASED_TAG_RE.match(tag or ""):
        return None
    return tag_declared("uv", tag, shown, where, line_no)


def _uv_step_declared(path: Path, step: _Instruction, args: dict[str, str], stages: dict[str, int]) -> list[Declared]:
    """uv in a `COPY --from=<uv image>`, a `RUN --mount=from=<uv image>`, or a
    `pip install uv==X` (pip, pip3, pip3.N, pipx, `python -m pip`) in a RUN."""
    out: list[Declared] = []
    for word in _words(step.args, path):
        if not word.startswith("--"):
            break  # an instruction's flags come before its arguments
        low = word.lower()
        if step.keyword == "COPY" and low.startswith("--from="):
            found = _uv_image_declared(word[7:], args, stages, f"COPY {word}", "the image `COPY --from` takes uv from",
                                       step.line)
            out.extend([found] if found else [])
        elif step.keyword == "RUN" and low.startswith("--mount="):
            for part in word[8:].split(","):
                key, eq, value = part.partition("=")
                if eq and key.strip().lower() == "from":
                    found = _uv_image_declared(value, args, stages, f"RUN --mount=from={value}",
                                               "the image a `RUN --mount` takes uv from", step.line)
                    out.extend([found] if found else [])
    if step.keyword == "RUN":
        out.extend(_pip_uv_declared(step))
    if step.keyword in ("RUN", "ADD"):
        out.extend(_installer_declared(step))
    return out


def _installer_declared(step: _Instruction) -> list[Declared]:
    """uv's installer script in an `ADD` or `RUN`: `astral.sh/uv/X.Y.Z/install.sh`
    (or `.ps1`) installs that release, `astral.sh/uv/install.sh` the newest."""
    out: list[Declared] = []
    where = f"uv's installer script in a{'n' if step.keyword == 'ADD' else ''} {step.keyword}"
    found = {m.group(0): m.group(1) for m in _INSTALLER_RE.finditer(step.args)}  # file order, once each
    for shown, release in found.items():
        out.append(Declared("uv", shown, where, step.line, version=parse_version(release) if release else None,
                            advice="name a release in the installer's URL (`astral.sh/uv/X.Y.Z/install.sh`)"))
    return out


def _pip_uv_declared(step: _Instruction) -> list[Declared]:
    pins: dict[str, None] = {}
    for command in _COMMAND_SPLIT_RE.split(step.args):
        argv = split_words(command)
        for i in range(1, len(argv)):
            if argv[i] == "install" and _PIP_NAME_RE.fullmatch(argv[i - 1].rsplit("/", 1)[-1]):
                pins.update((w, None) for w in argv[i + 1:] if _UV_PIN_RE.fullmatch(w))
                break
    out = []
    for word in pins:
        version = _pad(parse_version(word[4:]) or (), 3)[:3]  # PEP 440: `==0.13` is 0.13.0
        out.append(Declared("uv", word, "`pip install` in a RUN", step.line, version=version,
                            advice=_PIN_A_RELEASE))
    return out


def _toml_key_line(text: str, table: str, key: str) -> int | None:
    """The line that sets `key` in `[table]` ("" for the top level), else the first
    line naming the key. One pass, a fixed test per line."""
    current = ""
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("["):
            inner = stripped[2:] if stripped.startswith("[[") else stripped[1:]
            end = inner.find("]")
            if end >= 0:
                current = "".join(inner[:end].split()).replace('"', "").replace("'", "")
            continue
        if current == table:
            name, eq, _ = stripped.partition("=")
            if eq and name.strip().strip("\"'") == key:
                return number
    return find_line_number(text, key)


def _required_version_declared(path: Path, text: str) -> list[Declared]:
    """`required-version` in uv.toml or pyproject.toml's `[tool.uv]`, at the lowest
    release it admits (a PEP 440 specifier, uv's settings reference says)."""
    try:
        data = loads_toml(text, path)
    except ValueError:  # TOMLDecodeError and RefusedTOML
        return []
    in_pyproject = path.name.lower() == "pyproject.toml"
    tool = data.get("tool") if in_pyproject else None
    table = (tool.get("uv") if isinstance(tool, dict) else None) if in_pyproject else data
    spec = table.get("required-version") if isinstance(table, dict) else None
    if not isinstance(spec, str) or not spec.strip():
        return []
    spans = parse_range(spec, "pep440")
    if not spans:
        return []
    lowest = tuple(min(lo for lo, _ in spans))
    where = "pyproject.toml [tool.uv]" if in_pyproject else path.name
    return [Declared(
        "uv", f'required-version = "{spec[:_SHOWN_MAX]}"', where,
        _toml_key_line(text, "tool.uv" if in_pyproject else "", "required-version"), version=lowest,
        note=f"the lowest release `{spec[:_SHOWN_MAX]}` admits; required-version says which uv may work on "
             "the project, not which one does",
        advice=_PIN_A_RELEASE, folder=path.parent,
    )]


def _mise_declared(path: Path, text: str) -> list[Declared]:
    """`uv` and `pnpm` under `[tools]` in mise.toml or .mise.toml: a version, a list
    of them, or a table with `version`."""
    try:
        data = loads_toml(text, path)
    except ValueError:
        return []
    tools = data.get("tools")
    if not isinstance(tools, dict):
        return []
    out: list[Declared] = []
    for name in _TOOLS:
        value = tools.get(name)
        values = value if isinstance(value, list) else [value]
        wanted = dict.fromkeys(v.strip() for v in (x.get("version") if isinstance(x, dict) else x for x in values)
                               if isinstance(v, str) and v.strip())
        line = _toml_key_line(text, "tools", name) if wanted else None
        for one in wanted:
            found = _value_declared(name, one, f"{path.name} [tools]", line, _PIN_A_RELEASE)
            out.append(dataclasses.replace(found, shown=f'{name} = "{one[:_SHOWN_MAX]}"', folder=path.parent))
    return out


def _package_tools_declared(path: Path, text: str) -> list[Declared]:
    """pnpm in package.json: `packageManager` (`pnpm@X`, with or without a
    `+sha512...` hash), `engines.pnpm` and a pnpm `devEngines.packageManager`'s
    `version` at the lowest release each admits, and `volta.pnpm`. The first two
    and the third are what `pnpm/action-setup` installs when its step names no
    `version` (its README, v6.1.1)."""
    try:
        data = loads_json(text, path)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    out: list[Declared] = []
    manager = data.get("packageManager")
    if isinstance(manager, str) and manager[:5].lower() == "pnpm@":
        value = manager[5:].split("+", 1)[0].strip()
        found = _value_declared("pnpm", value, "packageManager", find_line_number(text, '"packageManager"'),
                                _PIN_A_RELEASE)
        out.append(dataclasses.replace(found, shown=f'"packageManager": "pnpm@{value[:_SHOWN_MAX]}"'))
    engines = data.get("engines")
    spec = engines.get("pnpm") if isinstance(engines, dict) else None
    out.extend(_pnpm_range_declared(spec, "engines.pnpm", text))
    dev = data.get("devEngines")
    managers = dev.get("packageManager") if isinstance(dev, dict) else None
    for one in managers if isinstance(managers, list) else [managers]:
        if isinstance(one, dict) and str(one.get("name", "")).strip().lower() == "pnpm":
            out.extend(_pnpm_range_declared(one.get("version"), "devEngines.packageManager", text))
    volta = data.get("volta")
    pinned = volta.get("pnpm") if isinstance(volta, dict) else None
    if isinstance(pinned, str) and pinned.strip():
        found = _value_declared("pnpm", pinned.strip(), "volta.pnpm", find_line_number(text, '"volta"'),
                                _PIN_A_RELEASE)
        out.append(dataclasses.replace(found, shown=f'"volta": {{"pnpm": "{pinned.strip()[:_SHOWN_MAX]}"}}'))
    return [dataclasses.replace(d, folder=path.parent) for d in out]


def _pnpm_range_declared(spec: object, where: str, text: str) -> list[Declared]:
    """A pnpm range in package.json (`engines.pnpm`, the `version` of a pnpm
    `devEngines.packageManager`), judged at the lowest release it admits."""
    if not isinstance(spec, str) or not spec.strip():
        return []
    spans = parse_range(spec, "npm")
    if not spans:
        return []
    shown = spec[:_SHOWN_MAX]
    table = where.split(".", 1)[0]
    key = "pnpm" if table == "engines" else "version"
    return [Declared(
        "pnpm", f'"{key}": "{shown}"', where, find_line_number(text, f'"{table}"'),
        version=tuple(min(lo for lo, _ in spans)),
        note=f"the lowest release `{shown}` admits; {table} says which pnpm the package accepts, not which one runs",
        advice=_PIN_A_RELEASE,
    )]


def _is_workflow(path: Path) -> bool:
    """A workflow GitHub runs: a .yml or .yaml file directly in `.github/workflows/`."""
    return (path.suffix.lower() in (".yml", ".yaml") and path.parent.name == "workflows"
            and path.parent.parent.name == ".github")


def _env_map(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {k: (str(v).lower() if isinstance(v, bool) else str(v)) for k, v in value.items()
            if isinstance(k, str) and k in _ENV_KEYS and v is not None}


def _uses_lines(text: str) -> dict[str, list[int]]:
    """The line of each `uses: astral-sh/setup-uv@` and `uses: pnpm/action-setup@`,
    in file order, counted in one pass."""
    out: dict[str, list[int]] = {}
    line, last = 1, 0
    for m in _USES_RE.finditer(text):
        line += text.count("\n", last, m.start())
        last = m.start()
        out.setdefault(m.group(1).lower(), []).append(line)
    return out


def _step_input(lines: list[str], uses_line: int, key: str) -> tuple[int, str] | None:
    """The line and raw text of input `key` in the step whose `uses:` sits on
    `uses_line` (1-based): read on until the step ends, `_STEP_WINDOW` lines at most."""
    column = lines[uses_line - 1].find("uses")
    for index in range(uses_line, min(len(lines), uses_line + _STEP_WINDOW)):
        line = lines[index]
        body = line.lstrip(" ")
        if not body.strip() or body.startswith("#"):
            continue
        depth = len(line) - len(body)
        if depth < column:
            return None  # the next step, or the job's next key
        if depth > column and body.startswith(key + ":"):
            return index + 1, body[len(key) + 1:].split(" #", 1)[0].strip().strip("\"'")
    return None


def _workflow_declared(path: Path, text: str) -> list[Declared]:
    """uv and pnpm as a workflow's `astral-sh/setup-uv` and `pnpm/action-setup`
    steps install them, each with the workflow's and its job's `env:`."""
    try:
        data = load_yaml(text, path)
    except yaml.YAMLError:
        return []
    jobs = data.get("jobs") if isinstance(data, dict) else None
    if not isinstance(jobs, dict):
        return []
    lines = _uses_lines(text)
    text_lines = text.splitlines()
    seen: dict[str, int] = {}
    inputs: dict[int, tuple[int, str] | None] = {}
    top = _env_map(data.get("env"))
    root = path.parent.parent.parent  # the folder `.github` is in
    out: list[Declared] = []
    for job in jobs.values():
        steps = job.get("steps") if isinstance(job, dict) else None
        if not isinstance(steps, list):
            continue
        env = tuple(sorted({**top, **_env_map(job.get("env"))}.items()))
        for step in steps:
            uses = step.get("uses") if isinstance(step, dict) else None
            action = uses.split("@", 1)[0].strip().lower() if isinstance(uses, str) else ""
            if action not in _ACTIONS:
                continue
            k = seen[action] = seen.get(action, -1) + 1
            at = lines.get(action, [])
            uses_line = at[min(k, len(at) - 1)] if at else None
            if uses_line is not None and uses_line not in inputs:
                # Once per `uses:` line: steps YAML reads that no line matched (a flow
                # mapping) share the last one, and must not each re-read its window.
                inputs[uses_line] = _step_input(text_lines, uses_line, "version")
            given = inputs.get(uses_line) if uses_line is not None else None
            found = _action_declared(_ACTIONS[action], str(uses), step.get("with"), uses_line, given)
            if found is not None:
                out.append(dataclasses.replace(found, env=env, folder=root))
    return out


def _action_declared(subject: str, uses: str, inputs: object, line_no: int | None,
                     given_line: tuple[int, str] | None = None) -> Declared | None:
    """What a setup step's `version` input installs. setup-uv takes a release,
    `latest`, `latest-known`, or a semver or PEP 440 range resolved to its newest
    match (its oldest with `resolution-strategy: lowest`), and with no `version`
    or `version-file` the `required-version` of uv.toml or pyproject.toml, else
    the newest release; pnpm/action-setup takes a version, and with none reads
    package.json's `packageManager`, which `_package_tools_declared` reads.
    `given_line` is the `version:` line and its text as written, which a YAML
    number would lose. GitHub passes the action the value YAML reads, so an
    unquoted `12.10` installs 12.1 (the setup-python `3.10` problem): the value is
    judged, and the text as written goes in the evidence."""
    given = inputs if isinstance(inputs, dict) else {}
    version = given.get("version")
    yaml_note = ""
    if given_line is not None and version is not None:
        line_no = given_line[0]
        raw = given_line[1]
        if not isinstance(version, str) and raw and raw != str(version):
            yaml_note = (f"YAML reads the unquoted `{raw[:_SHOWN_MAX]}` as the number {version}, which is what the "
                         "step gets; quote it")
    step = f"`{uses[:_SHOWN_MAX]}` step"
    advice = "set `version:` to a full release"
    if version is None or not str(version).strip():
        if subject == "pnpm" or given.get("version-file"):
            return None  # package.json's packageManager, or the file it names, decides
        return Declared("uv", f"uses: {uses[:_SHOWN_MAX]}", f"{step} with no `version` or `version-file`, which "
                        "installs the release a uv.toml or pyproject.toml `required-version` names, else the newest",
                        line_no, advice=advice)
    value = str(version).strip()
    shown = f"version: {value[:_SHOWN_MAX]}"
    if _EXACT_RE.fullmatch(value):
        return Declared(subject, shown, step, line_no, version=parse_version(value), advice=advice, note=yaml_note)
    if value.lower() in ("latest", "latest-known"):
        return Declared(subject, shown, step, line_no, advice=advice)
    spans = parse_range(value, "npm") or parse_range(value, "pep440")
    if not spans:
        return None
    lowest = tuple(min(lo for lo, _ in spans))
    if subject == "uv" and str(given.get("resolution-strategy") or "").strip().lower() == "lowest":
        note = f"the lowest release `{value[:_SHOWN_MAX]}` admits, which `resolution-strategy: lowest` installs"
        return Declared(subject, shown, step, line_no, version=lowest, advice=advice,
                        note=f"{note}; {yaml_note}" if yaml_note else note)
    return Declared(subject, shown, f"{step}, a range it resolves to its newest match when the job runs", line_no,
                    advice=advice, floor=lowest, ceiling=tuple(max(hi for _, hi in spans)), note=yaml_note)


# ---- the settings an advisory's severity depends on ------------------------------------------

_UV_ROOTS_ID, _PNPM_GVS_ID = "GHSA-hq85-5cpj-mr62", "GHSA-jg5c-8mvg-5wph"
# uv reads a boolean variable as clap does (uv 0.13.14 `parse_boolish_environment_variable`).
_BOOLISH = {"y": True, "yes": True, "t": True, "true": True, "on": True, "1": True,
            "n": False, "no": False, "f": False, "false": False, "off": False, "0": False}


class _Settings:
    """What a project sets that `_adjust` asks about, each folder's files read once.

    uv looks for its configuration from the folder it runs in up through its
    parents and stops at the first folder holding a uv.toml or a pyproject.toml
    with `[tool.uv]` (uv 0.13.14 `FilesystemOptions::find`); `system-certs` and
    `native-tls` are uv.toml settings only, its settings reference says, so a
    pyproject.toml stops the walk without turning them on. pnpm reads its
    settings from the workspace's pnpm-workspace.yaml, where `virtualStoreType`
    wins over the older `enableGlobalVirtualStore`; the GHSA names the .npmrc
    spelling `enable-global-virtual-store=true`, so a .npmrc on the way counts too,
    although pnpm's settings page says pnpm 11 and later read only auth, registry,
    TLS, proxy and local-address settings there. Each walk stops at the scan root.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self.read: set[str] = set()
        self._uv: dict[Path, str] = {}
        self._pnpm: dict[Path, str] = {}

    def _chain(self, folder: Path | None) -> Iterator[Path]:
        here = folder if folder is not None else self.root
        if here != self.root and self.root not in here.parents:
            return  # never read above or beside the scan root
        while True:
            yield here
            if here == self.root or here.parent == here:
                return
            here = here.parent

    def _text(self, path: Path) -> str | None:
        if not path.is_file():
            return None
        try:
            text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
        except OSError:
            return None
        try:
            self.read.add(path.relative_to(self.root).as_posix())
        except ValueError:
            pass
        return text

    def _walk(self, memo: dict[Path, str], folder: Path | None, decide: Callable[[Path], str | None]) -> str:
        """The first answer `decide(folder)` gives from `folder` up, memoized for
        every folder passed, so each folder's files are read once a scan."""
        pending: list[Path] = []
        answer = ""
        for here in self._chain(folder):
            if here in memo:
                answer = memo[here]
                break
            pending.append(here)
            found = decide(here)
            if found is not None:
                answer = found
                break
        for here in pending:
            memo[here] = answer
        return answer

    def uv_certs(self, folder: Path | None) -> str:
        return self._walk(self._uv, folder, self._uv_folder)

    def pnpm_store(self, folder: Path | None) -> str:
        return self._walk(self._pnpm, folder, self._pnpm_folder)

    def _toml(self, path: Path) -> dict[str, object] | None:
        text = self._text(path)
        if text is None:
            return None
        try:
            return loads_toml(text, path)
        except ValueError:
            return {}

    def _uv_folder(self, here: Path) -> str | None:
        """Why uv here trusts another store ("" for not), or None: no uv config here."""
        data = self._toml(here / "uv.toml")
        if data is not None:
            shown = self._shown(here / "uv.toml")
            if data.get("system-certs") is True:
                return f"{shown} sets `system-certs = true`"
            if data.get("system-certs") is None and data.get("native-tls") is True:
                return f"{shown} sets `native-tls = true`"
            return ""
        data = self._toml(here / "pyproject.toml")
        tool = data.get("tool") if data else None
        return "" if isinstance(tool, dict) and isinstance(tool.get("uv"), dict) else None

    def _pnpm_folder(self, here: Path) -> str | None:
        """Why pnpm here uses the global virtual store ("" for not), or None: no
        workspace file here, so look further up."""
        npmrc = self._text(here / ".npmrc")
        for line in (npmrc or "").splitlines():
            key, eq, value = line.partition("=")
            if eq and key.strip().lower() == "enable-global-virtual-store" and value.strip().strip("\"'").lower() == "true":
                return f"{self._shown(here / '.npmrc')} sets `enable-global-virtual-store=true`"
        text = self._text(here / "pnpm-workspace.yaml")
        if text is None:
            return None
        try:
            data = load_yaml(text, here / "pnpm-workspace.yaml")
        except yaml.YAMLError:
            return ""
        data = data if isinstance(data, dict) else {}
        shown = self._shown(here / "pnpm-workspace.yaml")
        kind = data.get("virtualStoreType")
        if isinstance(kind, str):
            return f"{shown} sets `virtualStoreType: global`" if kind.strip().lower() == "global" else ""
        return f"{shown} sets `enableGlobalVirtualStore: true`" if data.get("enableGlobalVirtualStore") is True else ""

    def _shown(self, path: Path) -> str:
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.name


def _uv_env_certs(env: dict[str, str]) -> str | None:
    """Why the declaring file's environment keeps uv off its bundled roots ("" for
    not), or None when it sets nothing about them. `SSL_CERT_FILE` and
    `SSL_CERT_DIR` replace the default source outright (uv's TLS certificates
    page); `UV_SYSTEM_CERTS` beats the deprecated `UV_NATIVE_TLS`."""
    for key in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        if env.get(key, "").strip():
            return f"the file sets `{key}`, which replaces the bundled roots"
    for key in ("UV_SYSTEM_CERTS", "UV_NATIVE_TLS"):
        flag = _BOOLISH.get(env.get(key, "").strip().lower())
        if flag is not None:
            return f"the file sets `{key}={env[key].strip()}`" if flag else ""
    return None


def _adjust(advisory: Advisory, declared: Declared, settings: _Settings) -> tuple[Severity, str] | None:
    """The severity a setting gives a tool advisory, with why, or None for the
    advisory's own. uv's bundled-root flaw is MEDIUM where uv verifies against
    another store; pnpm's store escape is HIGH where the global virtual store is
    on and MEDIUM where nothing read turns it on (both advisories score 10.0
    or 9.1 with that setting left out of the vector)."""
    env = dict(declared.env)
    if advisory.id == _UV_ROOTS_ID:
        why = _uv_env_certs(env)
        why = settings.uv_certs(declared.folder) if why is None else why
        return (Severity.MEDIUM, f"{why}, so uv does not verify against the bundled roots this advisory is about"
                ) if why else None
    if advisory.id == _PNPM_GVS_ID:
        if env.get("PNPM_CONFIG_VIRTUAL_STORE_TYPE", "").strip().lower() == "global":
            why = "the file sets `PNPM_CONFIG_VIRTUAL_STORE_TYPE=global`"
        else:
            why = settings.pnpm_store(declared.folder)
        if why:
            return Severity.HIGH, f"{why}, which turns on the global virtual store the flaw needs"
        return Severity.MEDIUM, ("nothing read turns on the global virtual store the flaw needs, and it is off by "
                                 "default for project installs")
    return None


# ---- libraries that bundle a codec ------------------------------------------------------

_LOCKFILES = {
    "uv.lock": ("pypi", "uv.lock"), "poetry.lock": ("pypi", "poetry.lock"), "pipfile.lock": ("pypi", "pipfile.lock"),
    "package-lock.json": ("npm", "package-lock.json"), "npm-shrinkwrap.json": ("npm", "package-lock.json"),
    "pnpm-lock.yaml": ("npm", "pnpm-lock.yaml"), "yarn.lock": ("npm", "yarn.lock"),
}
_PIN_MANIFESTS = ("pyproject.toml", "pipfile")
_REGISTRY = {"py": "pypi", "js": "npm"}


def _library_subject(registry: str, name: str) -> str:
    return _subject_key(f"{registry}:{name}")


def _library_findings(path: Path, rel: str, advisories: Advisories) -> list[Finding]:
    wanted: dict[str, set[str]] = {}
    for subject in advisories.by_subject:
        registry, _, name = subject.partition(":")
        if name:
            wanted.setdefault(registry, set()).add(name)
    low = path.name.lower()
    hits: list[tuple[str, str, Version, int | None, str]] = []  # subject, name, version, line, how
    if low in _LOCKFILES:
        registry, reader = _LOCKFILES[low]
        if registry not in wanted:
            return []
        text = read_text(path, MAX_LOCKFILE_BYTES)
        if text is None:
            return []
        for name, rows in sorted(_lockfile_raw_entries(text, reader, wanted[registry]).items()):
            seen_raw: set[str] = set()
            for line, raw in rows:
                if raw in seen_raw:  # one finding per release the lockfile resolves, at its first entry
                    continue
                seen_raw.add(raw)
                version = parse_version(raw)
                if version is not None:
                    hits.append((_library_subject(registry, name), name, version, line, f"{path.name} resolves {name} {raw}"))
    else:
        manifest = read_manifest(path)
        if manifest is None:
            return []
        for declaration in manifest.declarations:
            pinned_registry = _REGISTRY.get(declaration.ecosystem or "")
            if pinned_registry is None:
                continue
            pinned_subject = _library_subject(pinned_registry, declaration.name)
            pinned = exact_pin(declaration) if pinned_subject in advisories.by_subject else None
            pinned_version = parse_version(pinned) if pinned else None
            if pinned_version is not None:
                hits.append((pinned_subject, declaration.name, pinned_version,
                             manifest.line_of(declaration), f"`{declaration.text}` in {path.name}"))
    findings: list[Finding] = []
    for subject, name, version, at, how in hits:
        verdicts = [v for a in advisories.by_subject.get(subject, ()) if (v := judge(a, subject, version))]
        if verdicts:
            findings.append(_finding(_ADV_003, rel, f"{how}: {name} {_dotted(version)}", verdicts, at, subject,
                                     version, advisories))
    return findings


# ---- findings ------------------------------------------------------------------------------


def _finding(rule: str, rel: str, lead: str, verdicts: list[Verdict], line: int | None, subject: str,
             version: Version | None, advisories: Advisories, note: str = "",
             adjust: Callable[[Advisory], tuple[Severity, str] | None] | None = None,
             severity: Severity | None = None) -> Finding:
    """One finding for a declaration's verdicts, at the most severe advisory's
    severity, or at `severity` when the caller has decided it (`_floor_finding`)."""
    parts = []
    for verdict in verdicts:
        if verdict.fixed is not None:
            parts.append(f"below {verdict.fixed}, the fixed release on its line, for {verdict.advisory.label}")
        else:
            key = line_key(subject, version) if version else None
            eol = advisories.eol_note(subject, key) if key else ""
            parts.append(f"on a line with no fixed release for {verdict.advisory.label}{eol}")
    evidence = f"{lead} is " + "; and ".join(parts) + "."
    if note:
        evidence += f" ({note}.)"
    severities = []
    for verdict in verdicts:
        adjusted = adjust(verdict.advisory) if adjust is not None else None
        if adjusted is None:
            severities.append(verdict.advisory.severity)
            continue
        severities.append(adjusted[0])
        evidence += f" ({verdict.advisory.id} is reported {adjusted[0].name}: {adjusted[1]}.)"
    finding = make_finding(rule, rel, evidence, line)
    if severity is None:
        severity = max(severities, key=lambda s: s.numeric())
    if severity is not finding.severity:
        # The advisory decides how severe its flaw is; a KEV entry is CRITICAL; a
        # tool advisory's severity can turn on a setting (`_adjust`).
        finding = dataclasses.replace(finding, severity=severity)
    return finding


def _breakpoints(advisory: Advisory, subject: str) -> list[Version]:
    """Where `judge` can change its answer for `subject`: each fix, where the flaw
    arrived (on every line, or on one), and the first release of each line the
    advisory names and of the line after it. Between two of these, every release
    gets the same answer, so a range is judged at its floor and at each of them
    inside it: as many probes as the advisory has rows, whatever the range spans."""
    width = _line_width(subject)
    points: list[Version] = []
    for text in (*advisory.fixed_by_line.values(), *advisory.affected_from_by_line.values(),
                 advisory.affected_from or ""):
        version = parse_version(text) if text else None
        if version is not None:
            points.append(version)
    for key in (*advisory.fixed_by_line, *advisory.affected_from_by_line):
        start = parse_version(key)
        if start is not None and len(start) >= width:
            points += [start[:width], start[:width - 1] + (start[width - 1] + 1,)]
    return points


def _range_reach(advisory: Advisory, subject: str, floor: Version,
                 ceiling: Version) -> tuple[Version, Verdict] | str | None:
    """How much of the releases from `floor` to below `ceiling` the advisory
    reaches: all of them (the verdict on the range's top segment, where its newest
    match sits, with a release there), none (None), or "some"."""
    probes = [floor] + sorted(p for p in _breakpoints(advisory, subject) if _lt(floor, p) and _lt(p, ceiling))
    verdicts = [judge(advisory, subject, p) for p in probes]
    if all(v is None for v in verdicts):
        return None
    top = verdicts[-1]
    if top is None or any(v is None for v in verdicts):
        return "some"
    return probes[-1], top


_WIDE = 4  # numbers a release is padded to before versions of any length are ordered as tuples


@dataclass(frozen=True)
class _Admitted:
    """A range's spans, padded and split for binary search."""

    lows: list[Version]
    highs: list[Version]

    @classmethod
    def of(cls, spans: tuple[tuple[Version, Version], ...]) -> _Admitted:
        return cls([_pad(lo, _WIDE) for lo, _ in spans], [_pad(hi, _WIDE) for _, hi in spans])

    def admits(self, version: Version) -> bool:
        at = bisect_right(self.lows, _pad(version, _WIDE)) - 1
        return at >= 0 and _pad(version, _WIDE) < self.highs[at]

    def lowest_in(self, start: Version, end: Version | None) -> Version | None:
        """The lowest admitted release from `start` up to below `end` (no end: None)."""
        at = bisect_right(self.highs, start)  # the first span that ends past `start`
        if at == len(self.lows):
            return None
        lowest = max(self.lows[at], start)
        return lowest if end is None or lowest < end else None


def _first_unreached(advisory: Advisory, subject: str, admitted: _Admitted) -> Version | None:
    """The lowest release the range admits that the advisory does not reach, or
    None: it reaches them all. `_breakpoints` cut the releases into pieces, each
    one answer of `judge` from its first release up to the next point, so only
    the pieces it does not reach are searched, a binary search each."""
    points = sorted({_pad(p, _WIDE) for p in _breakpoints(advisory, subject)})
    starts = [_pad((), _WIDE), *points]
    for piece, start in enumerate(starts):
        if judge(advisory, subject, start) is not None:
            continue
        found = admitted.lowest_in(start, points[piece] if piece < len(points) else None)
        if found is not None:
            return found  # pieces run upward, so the first one the range meets holds the lowest
    return None


def _carrying_the_fix(advisory: Advisory, admitted: _Admitted, unreached: Version) -> list[str]:
    """What the range admits that carries the fix: the fixed releases on the
    advisory's lines it admits, or, where it admits none, `unreached`, the lowest
    release it does not reach (on a line newer than every fix)."""
    fixed = sorted((v, text) for text in advisory.fixed_by_line.values()
                   if (v := parse_version(text)) is not None and admitted.admits(v))
    return [text for _, text in fixed] or [_dotted(unreached[:3])]


def _series(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _floor_finding(rel: str, lead: str, declared: Declared, verdicts: list[Verdict],
                   advisories: Advisories) -> Finding:
    """An `engines.node` range whose lowest release an advisory reaches.

    `engines` says which releases the package accepts, not which one runs. An
    advisory keeps its severity only where it reaches every release the range
    admits (an exact version, or a range that stops below the fix): then no
    runtime the package accepts carries the fix. Where the range also admits a
    release that carries it (`>=20`, `^20.19.0 || >=22.12.0`, `24.x`), the range is
    a floor that lets an affected release run, not an affected runtime the
    project pins, and that advisory counts LOW. A range whose lowest release no
    advisory reaches is never judged here, as before, though a later line it
    admits may be affected."""
    admitted = _Admitted.of(declared.spans)
    whole: list[Verdict] = []
    rest: list[str] = []
    for verdict in verdicts:
        unreached = _first_unreached(verdict.advisory, declared.subject, admitted)
        if unreached is None:
            whole.append(verdict)
        else:
            releases = _carrying_the_fix(verdict.advisory, admitted, unreached)
            rest.append(f"{_series(releases)} for {verdict.advisory.id}")
    note = declared.note + "."
    if whole:
        ids = _series([v.advisory.id for v in whole])
        note += (f" Every release the range admits is affected by {ids}, so no runtime the package accepts "
                 f"carries {'its fix' if len(whole) == 1 else 'their fixes'}")
        if rest:
            note += (f"; it also admits releases that carry the fix for the rest ({'; '.join(rest)}), "
                     "which alone would be reported LOW")
    else:
        note += (f" The range also admits releases that carry the fix ({'; '.join(rest)}), so it is a floor "
                 "that admits affected releases, not an affected runtime the project pins, and is reported LOW")
    severity = max((v.advisory.severity for v in whole), key=lambda s: s.numeric()) if whole else Severity.LOW
    return _finding(_ADV_001, rel, lead, verdicts, declared.line_no, declared.subject, declared.version,
                    advisories, note, severity=severity)


def _runtime_findings(rel: str, declared: Declared, advisories: Advisories,
                      settings: _Settings | None = None) -> list[Finding]:
    found = advisories.by_subject.get(declared.subject, ())
    if not found:
        return []
    name = _DISPLAY.get(declared.subject, declared.subject)
    tool = declared.subject in _TOOLS
    rule = _ADV_004 if tool else _ADV_001
    adjust = (lambda a: _adjust(a, declared, settings)) if tool and settings is not None else None
    pin = declared.advice or "pin a full version or a digest"
    if declared.version is not None:
        verdicts = [v for a in found if (v := judge(a, declared.subject, declared.version))]
        if not verdicts:
            return []
        lead = f"`{declared.shown}` ({declared.where}): {name} {_dotted(declared.version)}"
        if declared.spans and not tool:
            return [_floor_finding(rel, lead, declared, verdicts, advisories)]
        return [_finding(rule, rel, lead, verdicts, declared.line_no, declared.subject, declared.version,
                         advisories, declared.note, adjust)]
    if declared.note in ("not CPython", "not judged"):
        return []
    if declared.line is not None:
        results = [judge_line(a, declared.subject, declared.line) for a in found]
        verdicts = [r for r in results if isinstance(r, Verdict)]
        if verdicts:
            lead = f"`{declared.shown}` ({declared.where}): {name} {declared.line}.x, any patch release,"
            line_version = parse_version(declared.line)
            return [_finding(rule, rel, lead, verdicts, declared.line_no, declared.subject, line_version,
                             advisories, adjust=adjust)]
        floating = [a for a, r in zip(found, results) if r == "floating"]
        if not floating:
            return []
        fixes = ", ".join(f"{a.fixed_by_line[declared.line]} for {a.id}" for a in floating)
        if declared.managed:
            advice = (f"the platform picks the patch release of {name} {declared.line}; confirm it runs "
                      f"{fixes} or later")
        else:
            advice = f"it floats over the {declared.line} line, so AAK cannot tell whether it has {fixes}; {pin}"
        return [make_finding(_ADV_002, rel, f"`{declared.shown}` ({declared.where}): {advice}.",
                             declared.line_no)]
    if declared.floor is not None and declared.ceiling is not None:
        reach = [_range_reach(a, declared.subject, declared.floor, declared.ceiling) for a in found]
        whole = [r for r in reach if isinstance(r, tuple)]
        if whole:
            lead = (f"`{declared.shown}` ({declared.where}): every {name} release from {_dotted(declared.floor)} "
                    f"below {_dotted(declared.ceiling)}")
            return [_finding(rule, rel, lead, [v for _, v in whole], declared.line_no, declared.subject,
                             max(at for at, _ in whole), advisories, declared.note, adjust)]
        if all(r is None for r in reach):
            return []  # no release the range admits is one an advisory names
    fixes = "; ".join(
        f"{a.id}: " + ", ".join(f"{fixed} on {line}" for line, fixed in sorted(a.fixed_by_line.items()))
        for a in found
    )
    return [make_finding(
        _ADV_002, rel,
        f"`{declared.shown}` ({declared.where}) names no {name} release, so AAK cannot tell whether it has "
        f"the fixes ({fixes}); {pin}." + (f" ({declared.note}.)" if declared.floor is not None and declared.note else ""),
        declared.line_no,
    )]


# ---- the scan -------------------------------------------------------------------------------

_VERSION_FILES = frozenset({".nvmrc", ".node-version", ".python-version", ".tool-versions"})
_RUNTIME_YAML = frozenset({"app.yaml", "app.yml", "serverless.yml", "serverless.yaml"})


def _is_mcp_config(path: Path, project_root: Path) -> bool:
    """An MCP config by its name at every depth, or a root server map of
    `discovery.MCP_SERVER_CONFIGS` whose name says nothing (`.gemini/settings.json`,
    `.continue/config.json`)."""
    low = path.name.lower()
    return (low in (".mcp.json", "mcp.json", "claude_desktop_config.json") or low.endswith(".mcp.json")
            or is_mcp_server_config(path, project_root))


def _is_pin_manifest(name: str) -> bool:
    low = name.lower()
    return low in _PIN_MANIFESTS or (low.startswith("requirements") and low.endswith(".txt"))


def _files(project_root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for name in sorted(filenames):
            low = name.lower()
            path = Path(dirpath) / name
            if (_dockerfile_kind(name) or name in _VERSION_FILES or low in _RUNTIME_YAML or low == "package.json"
                    or _is_mcp_config(path, project_root) or low in _LOCKFILES or _is_pin_manifest(name)
                    or low == "uv.toml" or low in _MISE_FILES or _is_workflow(path)):
                yield path


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report declared runtimes and bundled codecs below their fixed release.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    advisories = load_advisories()
    settings = _Settings(project_root)
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path in _files(project_root):
        rel = path.relative_to(project_root).as_posix()
        low = path.name.lower()
        declared: list[Declared] = []
        if low in _LOCKFILES or _is_pin_manifest(path.name):
            scanned.add(rel)
            findings.extend(_library_findings(path, rel, advisories))
            if low != "pyproject.toml":
                continue
        try:
            text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
        except OSError:
            continue
        scanned.add(rel)
        if low == "pyproject.toml" or low == "uv.toml":
            declared = _required_version_declared(path, text)
        elif _dockerfile_kind(path.name):
            declared = _dockerfile_declared(path, text)
        elif path.name in _VERSION_FILES:
            declared = [dataclasses.replace(d, folder=path.parent) if d.subject in _TOOLS else d
                        for d in _version_file_declared(path.name, text)]
        elif low in _RUNTIME_YAML:
            declared = _runtime_key_declared(path, text)
        elif low == "package.json":
            declared = _engines_declared(path, text) + _package_tools_declared(path, text)
            findings.extend(_library_findings(path, rel, advisories))
        elif low in _MISE_FILES:
            declared = _mise_declared(path, text)
        elif _is_workflow(path):
            declared = _workflow_declared(path, text)
        elif _is_mcp_config(path, project_root):
            declared = _mcp_declared(path, text)
        for one in declared:
            findings.extend(_runtime_findings(rel, one, advisories, settings))
    return findings, scanned | settings.read


__all__ = ["scan", "load_advisories", "advisories_summary", "judge", "judge_line", "parse_version"]

