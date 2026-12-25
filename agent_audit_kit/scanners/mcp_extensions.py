"""AAK-MCP-EXT-001: a dependency on an experimental MCP extension that is not pinned.

MCP 2026-07-28 moves optional features into extensions a server and client
negotiate through the `extensions` capability, and experimental ones live in
`experimental-ext-*` repositories, whose code changes without a release: the
specification says implementers "should pin to a tag or commit" (Extensions,
Experimental Extensions). A dependency that names one by a branch, by no ref at all,
or, from a registry, by a version range takes whatever was pushed last.

What is read, below the project root (skipped directories aside), in files that
spell `experimental-ext-` (or `_`/`.` for `-`):

* `package.json`: `dependencies`, `devDependencies`, `peerDependencies` and
  `optionalDependencies`, a git spec (`github:`, `gitlab:`, `bitbucket:`, `git+...`,
  `git://`, `git@host:...`, an `owner/repo` shorthand, an `https` URL of a GitHub,
  GitLab or Bitbucket repository) judged by its `#ref` (`#semver:` by its range), a
  registry spec by whether it is one exact version;
* `requirements*.txt` and the PEP 508 strings of `pyproject.toml` (`project`
  dependencies and optional dependencies, `dependency-groups`,
  `build-system.requires`): a `git+` URL judged by its `@ref`, a registry
  requirement by whether it is one `==` or `===` version; Poetry's dependency tables
  and uv's `tool.uv.sources`, a git source judged by `rev`, `tag` or `branch`;
* `Cargo.toml`: `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`,
  `[workspace.dependencies]` and their `[target.*]` forms, a git source judged by
  `rev`, `tag` or `branch`, a registry version by whether it is `=x.y.z`;
* `go.mod`: a Go requirement always records a version or a commit's
  pseudo-version, so only a `replace` that points an experimental module at a local
  directory is reported.

A ref counts as a commit when it is 7 to 40 hexadecimal digits and as a tag when
it reads as a version (`v0.3.1`); any other name is taken for a branch. An
experimental repository is one whose name starts `experimental-ext-`, a package
one whose name holds `experimental-ext-`.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from agent_audit_kit.models import Finding

from ._helpers import MANIFEST_MAX_BYTES, find_line_number, kept_dirs, loads_json, loads_toml, make_finding, read_text_capped, relative_posix
from ._manifest_deps import _json_positions, _logical_lines, _toml_positions

RULE_ID = "AAK-MCP-EXT-001"

_MARK_RE = re.compile(r"experimental[-_.]ext[-_.]", re.IGNORECASE)
_SHA_RE = re.compile(r"[0-9a-fA-F]{7,40}")
_TAG_RE = re.compile(r"v?\d+(?:\.\d+){0,3}(?:[-+][0-9A-Za-z.-]+)?")
_NPM_EXACT_RE = re.compile(r"=?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
_CARGO_EXACT_RE = re.compile(r"=\s*\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
_POETRY_EXACT_RE = re.compile(r"(?:==?\s*)?\d+(?:\.\d+)*(?:[a-z]+\d*)?(?:\.post\d+)?(?:\.dev\d+)?")
_PEP508_RE = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^;]*)")
_PEP440_EXACT_RE = re.compile(r"===?\s*[^\s,*;]+")
_GIT_HOSTS = ("github.com", "gitlab.com", "bitbucket.org")
_NPM_SECTIONS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
_CARGO_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")
_NO_REF = "no ref, so whatever its default branch holds"


def _experimental(name: str) -> bool:
    return bool(_MARK_RE.search(name))


def _repo_name(url: str) -> str:
    """The last path segment of a git URL or shorthand, without `.git`."""
    path = url.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    return path[:-4] if path.endswith(".git") else path


def ref_unpinned(ref: str | None) -> str | None:
    """Why a git ref does not pin a tag or commit, or None when it does."""
    if not ref:
        return _NO_REF
    if ref.startswith("semver:"):
        wanted = ref[len("semver:"):].strip()
        return None if _NPM_EXACT_RE.fullmatch(wanted) else f"the version range {wanted!r}"
    if _SHA_RE.fullmatch(ref) or _TAG_RE.fullmatch(ref):
        return None
    return f"the branch {ref!r}"


def _npm_git(spec: str) -> tuple[str, str | None] | None:
    """`(repository, ref)` of an npm git spec, or None for a registry or file spec."""
    body, _, ref = spec.partition("#")
    lowered = body.lower()
    if lowered.startswith(("github:", "gitlab:", "bitbucket:", "git+", "git://", "git@")):
        return body, ref or None
    if lowered.startswith(("http://", "https://")):
        host_path = lowered.split("://", 1)[1]
        host, _, path = host_path.partition("/")
        segments = [s for s in path.split("/") if s]
        if body.endswith(".git") or (host in _GIT_HOSTS and len(segments) == 2):
            return body, ref or None
        return None
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", body) and not body.startswith((".", "@")):
        return body, ref or None
    return None


def _pip_git(url: str) -> tuple[str, str | None]:
    """`(repository, ref)` of a `git+` URL: the ref is after the last `@` of its path."""
    head = url.split("#", 1)[0].strip()
    scheme_end = head.find("://")
    rest = head[scheme_end + 3:] if scheme_end >= 0 else head
    slash = rest.find("/")
    path = rest[slash:] if slash >= 0 else ""
    if "@" in path:
        repo_path, _, ref = path.rpartition("@")
        return head[:len(head) - len(path)] + repo_path, ref
    return head, None


def _finding(rel: str, what: str, why: str, line: int | None) -> Finding:
    return make_finding(RULE_ID, rel, f"{what} is not pinned to a tag or commit: {why}", line)


# ---- package.json ------------------------------------------------------------


def _package_json(rel: str, text: str, path: Path) -> list[Finding]:
    try:
        data = loads_json(text, path)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    found: list[Finding] = []
    positions: dict[tuple[str | int, ...], int] | None = None
    for section in _NPM_SECTIONS:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(spec, str):
                continue
            why: str | None = None
            git = _npm_git(spec.strip())
            if git is not None:
                if _experimental(_repo_name(git[0])):
                    why = ref_unpinned(git[1])
            elif "://" not in spec and not spec.startswith(("file:", "link:", "workspace:", "portal:")):
                wanted, target = spec.strip(), str(name)
                if wanted.startswith("npm:"):  # an alias: the package it names, at its version
                    alias = wanted[4:]
                    at = alias.find("@", 1)
                    target, wanted = (alias[:at], alias[at + 1:]) if at > 0 else (alias, "")
                if _experimental(target):
                    why = None if _NPM_EXACT_RE.fullmatch(wanted) else (
                        f"the version range {wanted!r}" if wanted else "no version")
            if why:
                if positions is None:
                    positions = _json_positions(text)
                found.append(_finding(rel, f"{name!r} in {section} ({spec!r})", why, positions.get((section, name))))
    return found


# ---- Python ------------------------------------------------------------------


def _requirement_problem(requirement: str) -> tuple[str, str] | None:
    """`(what, why)` for one PEP 508 or requirements-file line naming an
    experimental extension that is not pinned."""
    text = requirement.strip()
    if text.startswith(("-e ", "--editable ", "--editable=")):
        text = text.split(None, 1)[1] if " " in text else text.split("=", 1)[1]
    git_at = text.find("git+")
    if git_at >= 0:
        repo, ref = _pip_git(text[git_at:].split()[0])
        if not _experimental(_repo_name(repo)):
            return None
        why = ref_unpinned(ref)
        return (repr(text), why) if why else None
    m = _PEP508_RE.match(text)
    if m is None or not _experimental(m.group(1)) or "@" in text:
        return None
    specifier = m.group(3).strip()
    if _PEP440_EXACT_RE.fullmatch(specifier):
        return None
    return repr(text), (f"the version range {specifier!r}" if specifier else "no version")


def _requirements(rel: str, text: str) -> list[Finding]:
    found: list[Finding] = []
    for number, line in _logical_lines(text):
        problem = _requirement_problem(line.split(" --", 1)[0])
        if problem:
            found.append(_finding(rel, problem[0], problem[1], number))
    return found


def _git_table_problem(name: str, value: Any) -> tuple[str, str] | None:
    """A Poetry, uv or Cargo source table `{git = ..., rev | tag | branch}`."""
    if not isinstance(value, dict) or not isinstance(value.get("git"), str):
        return None
    if not _experimental(_repo_name(value["git"])):
        return None
    for pin in ("rev", "tag"):
        if isinstance(value.get(pin), str) and value[pin]:
            return None
    branch = value.get("branch")
    why = f"the branch {branch!r}" if isinstance(branch, str) and branch else _NO_REF
    return f"{name!r} from {value['git']!r}", why


def _table(data: Any, key: str) -> dict[str, Any]:
    value = data.get(key) if isinstance(data, dict) else None
    return value if isinstance(value, dict) else {}


def _pyproject(rel: str, text: str, path: Path) -> list[Finding]:
    try:
        data = loads_toml(text, path)
    except ValueError:
        return []
    found: list[tuple[str, str, tuple[str | int, ...]]] = []  # (what, why, where it sits in the document)
    project = _table(data, "project")
    lists: list[tuple[tuple[str, ...], Any]] = [
        (("project", "dependencies"), project.get("dependencies")),
        (("build-system", "requires"), _table(data, "build-system").get("requires")),
    ]
    lists.extend((("project", "optional-dependencies", k), v) for k, v in _table(project, "optional-dependencies").items())
    lists.extend((("dependency-groups", k), v) for k, v in _table(data, "dependency-groups").items())
    for where, value in lists:
        for index, requirement in enumerate(value if isinstance(value, list) else []):
            problem = _requirement_problem(requirement) if isinstance(requirement, str) else None
            if problem:
                found.append((problem[0], problem[1], (*where, index)))
    poetry = _table(_table(data, "tool"), "poetry")
    tables: list[tuple[tuple[str, ...], Any]] = [
        (("tool", "poetry", "dependencies"), poetry.get("dependencies")),
        (("tool", "poetry", "dev-dependencies"), poetry.get("dev-dependencies")),
    ]
    tables.extend((("tool", "poetry", "group", k, "dependencies"), g.get("dependencies"))
                  for k, g in _table(poetry, "group").items() if isinstance(g, dict))
    tables.append((("tool", "uv", "sources"), _table(_table(data, "tool"), "uv").get("sources")))
    for prefix, table in tables:
        if not isinstance(table, dict):
            continue
        for name, value in table.items():
            entries = value if isinstance(value, list) else [value]
            for index, entry in enumerate(entries):
                problem = _git_table_problem(str(name), entry)
                if problem is None and isinstance(entry, (str, dict)) and _experimental(str(name)):
                    version = entry if isinstance(entry, str) else entry.get("version")
                    if isinstance(version, str) and not _POETRY_EXACT_RE.fullmatch(version.strip()):
                        problem = (repr(str(name)), f"the version range {version!r}")
                if problem:
                    found.append((problem[0], problem[1], (*prefix, name, index) if isinstance(value, list)
                                  else (*prefix, name)))
    positions = _toml_positions(text) if found else {}
    return [_finding(rel, what, why, positions.get(where) or find_line_number(text, str(where[-1])))
            for what, why, where in found]


# ---- Cargo.toml ---------------------------------------------------------------


def _cargo_tables(data: dict[str, Any]) -> list[tuple[tuple[str, ...], Any]]:
    tables: list[tuple[tuple[str, ...], Any]] = [((s,), data.get(s)) for s in _CARGO_SECTIONS]
    workspace = data.get("workspace")
    if isinstance(workspace, dict):
        tables.append((("workspace", "dependencies"), workspace.get("dependencies")))
    targets = data.get("target")
    if isinstance(targets, dict):
        for target, body in targets.items():
            if isinstance(body, dict):
                tables.extend(((("target", target, s)), body.get(s)) for s in _CARGO_SECTIONS)
    return tables


def _cargo(rel: str, text: str, path: Path) -> list[Finding]:
    try:
        data = loads_toml(text, path)
    except ValueError:
        return []
    found: list[Finding] = []
    positions: dict[tuple[str | int, ...], int] | None = None
    for prefix, table in _cargo_tables(data):
        if not isinstance(table, dict):
            continue
        for name, value in table.items():
            problem = _git_table_problem(str(name), value)
            package = value.get("package") if isinstance(value, dict) else None
            crate = package if isinstance(package, str) else str(name)
            if problem is None and _experimental(crate):
                version = value if isinstance(value, str) else (value.get("version") if isinstance(value, dict) else None)
                if isinstance(version, str) and not _CARGO_EXACT_RE.fullmatch(version.strip()):
                    problem = (repr(crate), f"the version requirement {version!r}, which Cargo reads as a range")
            if problem:
                if positions is None:
                    positions = _toml_positions(text)
                line = positions.get((*prefix, name)) or find_line_number(text, str(name))
                found.append(_finding(rel, problem[0], problem[1], line))
    return found


# ---- go.mod ------------------------------------------------------------------

_GO_REPLACE_RE = re.compile(r"^\s*(?:replace\s+)?(\S+)(?:\s+\S+)?\s*=>\s*(\S+)")


def _go_mod(rel: str, text: str) -> list[Finding]:
    found: list[Finding] = []
    in_block = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("//", 1)[0].strip()
        if line.startswith("replace") and line.endswith("("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if not (line.startswith("replace ") or in_block) or "=>" not in line:
            continue
        m = _GO_REPLACE_RE.match(line)
        if m is None or not _experimental(m.group(1)):
            continue
        target = m.group(2)
        if target.startswith(("./", "../", "/")) or re.match(r"[A-Za-z]:[\\/]", target):
            found.append(_finding(rel, f"the Go module {m.group(1)!r} (replaced by {target!r})",
                                  "a local directory, so whatever is checked out there", number))
    return found


def _reader(name: str) -> str | None:
    if name == "package.json":
        return "npm"
    if name.startswith("requirements") and name.endswith(".txt"):
        return "requirements"
    if name == "pyproject.toml":
        return "pyproject"
    if name == "Cargo.toml":
        return "cargo"
    if name == "go.mod":
        return "go"
    return None


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report dependencies on experimental MCP extensions that are not pinned to a tag
    or commit.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for filename in sorted(filenames):
            kind = _reader(filename)
            if kind is None:
                continue
            path = Path(dirpath) / filename
            try:
                text = read_text_capped(path, MANIFEST_MAX_BYTES, errors="replace")
            except OSError:
                continue
            if not _MARK_RE.search(text):
                continue
            rel = relative_posix(path, project_root)
            scanned.add(rel)
            if kind == "npm":
                findings.extend(_package_json(rel, text, path))
            elif kind == "requirements":
                findings.extend(_requirements(rel, text))
            elif kind == "pyproject":
                findings.extend(_pyproject(rel, text, path))
            elif kind == "cargo":
                findings.extend(_cargo(rel, text, path))
            else:
                findings.extend(_go_mod(rel, text))
    return findings, scanned


__all__ = ["RULE_ID", "ref_unpinned", "scan"]
