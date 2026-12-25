"""AAK-GIT-CONFIG-EXEC-001: a git config in the scanned tree that makes git run a program.

A repository can tell git to run a program, and the commands that do it are the
read-only ones every coding agent runs in the background: `git status` and `git diff`
run the command `core.fsmonitor` names, and the clean filter of every file an
attributes line gives `filter=<driver>`; `git diff` and `git log -p` run a diff
driver's `textconv` or `command`, and `diff.external`. Manifold Security's GitSpawn
(CSA research note, 3 September 2026) used the repository's own `.git/config`;
Pillar Security (20 July 2026) escaped Cursor's sandbox through a git directory not
named `.git` (`git init --separate-git-dir=.git-alt`); Agentica before 1.6.6 let a
prompt-injected agent plant a nested repository with `core.fsmonitor` set, and the
host's `git status` ran it outside the sandbox (CVE-2026-154724).

This module never runs git on the scanned tree. It parses git config text itself, as
git-config(1) gives the syntax: `[section]`, `[section "subsection"]` (subsection case
kept) and the deprecated `[section.subsection]` (lowered); case-insensitive section and
variable names; `#` and `;` comments outside quotes; double-quoted values with `\\"`,
`\\\\`, `\\n`, `\\t` and `\\b`; a trailing backslash continuing a value; a bare name
meaning true. It reads:

- the project's own `.git/config` and `config.worktree`, and through a `commondir`
  file a linked worktree's common config, when that resolves inside the project;
- every nested repository: a directory named `.git`, and a `.git` file whose
  `gitdir: <path>` resolves inside the project (a submodule, `git init
  --separate-git-dir`, a git directory not named `.git`);
- `include.path` and `includeIf.<condition>.path` files that resolve inside the
  project, `_MAX_INCLUDE_DEPTH` levels deep, each file once; a conditional include
  is read whatever its condition, which is not evaluated;
- each repository's attributes: the `.gitattributes` files of its working tree (not
  those of a repository nested in it), `info/attributes` in its git directory, and a
  `core.attributesFile` inside the project, to know which filter and diff drivers an
  attributes line applies. Git does not follow a symbolic link to a `.gitattributes`
  file, and neither does this reader.

The walk skips `SKIP_DIRS` but `.git`, and the pairs in `SKIP_DIR_PAIRS`; it never
enters a `.git` directory, only opens the files named above inside it.
"""

from __future__ import annotations

import dataclasses
import errno
import os
import re
import shutil
from pathlib import Path
from typing import Iterator, NamedTuple

from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    SKIP_DIRS,
    FileNotRead,
    kept_dirs,
    make_finding,
    read_bytes_capped,
    read_text_capped,
    refuse,
    relative_posix,
)

RULE = "AAK-GIT-CONFIG-EXEC-001"
#: The walk's skip set: `.git` is not skipped by name, since a nested repository is what
#: this rule looks for; the walk never enters one (`_walk`).
_WALK_SKIP = SKIP_DIRS - {".git"}
_MAX_INCLUDE_DEPTH = 10
#: How much of a `.git` file is read for its `gitdir:` line.
_GITFILE_MAX_BYTES = 4096
_BOOLEANS = frozenset({"true", "false", "yes", "no", "on", "off", "1", "0", ""})
_FILTER_KEYS = ("clean", "smudge", "process")
_DIFF_KEYS = ("textconv", "command")
_SECTION_NAME_RE = re.compile(r"[A-Za-z0-9.-]+")
_VARIABLE_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*")


class Entry(NamedTuple):
    """One variable of a git config file.

    Attributes:
        section: The section name, lower case.
        subsection: The subsection, its case kept; None when there is none.
        name: The variable name, lower case.
        value: The value with quotes and escapes resolved; None for a bare name (true).
        line: The 1-based line the variable starts on.
    """

    section: str
    subsection: str | None
    name: str
    value: str | None
    line: int


# ---- git config syntax ----------------------------------------------------------------


def _header(text: str, start: int, end: int) -> tuple[str, str | None, int] | None:
    """The section and subsection a `[...]` header at `start` opens, read no further than
    `end` (its line's end), and where the rest of the line begins; None for a malformed
    header, which git rejects."""
    end_name = start + 1
    while end_name < end and text[end_name] not in ' \t]"':
        end_name += 1
    name = text[start + 1:end_name]
    pos = end_name
    while pos < end and text[pos] in " \t":
        pos += 1
    if pos < end and text[pos] == '"':
        sub: list[str] = []
        pos += 1
        while pos < end and text[pos] != '"':
            if text[pos] == "\\" and pos + 1 < end:
                pos += 1
            sub.append(text[pos])
            pos += 1
        if pos >= end or not name or not _SECTION_NAME_RE.fullmatch(name):
            return None
        pos += 1
        if pos >= end or text[pos] != "]":
            return None
        return name.lower(), "".join(sub), pos + 1
    if pos >= end or text[pos] != "]" or not name or not _SECTION_NAME_RE.fullmatch(name):
        return None
    section, dot, subsection = name.partition(".")
    return section.lower(), (subsection.lower() if dot else None), pos + 1


def _value(text: str, pos: int) -> tuple[str, int]:
    """The value starting at `pos` up to its end of line, continuation lines joined, and
    the position after it. One pass: each character is read once."""
    out: list[str] = []
    quoted = False
    keep = 0  # length of `out` up to the last character that is not unquoted space
    size = len(text)
    while pos < size:
        char = text[pos]
        if char == "\n":
            break
        if char == "\\":
            nxt = text[pos + 1] if pos + 1 < size else ""
            if nxt == "\n":
                pos += 2
                continue
            if nxt == "\r" and text[pos + 2:pos + 3] == "\n":
                pos += 3
                continue
            out.append({"n": "\n", "t": "\t", "b": "\b"}.get(nxt, nxt))
            keep = len(out)
            pos += 2
            continue
        if char == '"':
            quoted = not quoted
            pos += 1
            continue
        if not quoted and char in "#;":
            while pos < size and text[pos] != "\n":
                pos += 1
            break
        if char in " \t\r" and not quoted:
            if out:  # leading blanks are dropped, inner ones kept until trimmed
                out.append(char)
        else:
            out.append(char)
            keep = len(out)
        pos += 1
    return "".join(out[:keep]), pos


def parse_config(text: str) -> list[Entry]:
    """Every variable of a git config text, in order, as git-config(1)'s syntax reads it.

    A line git would reject (a variable before any section, a malformed header or name)
    is skipped and the parse goes on, so one bad line does not hide the rest.
    """
    entries: list[Entry] = []
    section: str | None = None
    subsection: str | None = None
    pos, size, line_no = 0, len(text), 1
    while pos < size:
        end = text.find("\n", pos)
        end = size if end < 0 else end
        start = pos
        while start < end and text[start] in " \t\r\ufeff":
            start += 1
        if start < end and text[start] == "[":
            header = _header(text, start, end)
            if header is None:
                section = None
                pos, line_no = end + 1, line_no + 1
                continue
            section, subsection, rest = header
            start = rest
            while start < end and text[start] in " \t\r":
                start += 1
        if start >= end or text[start] in "#;" or section is None:
            pos, line_no = end + 1, line_no + 1
            continue
        name_end = start
        while name_end < end and (text[name_end].isalnum() or text[name_end] == "-"):
            name_end += 1
        name = text[start:name_end]
        rest_at = name_end
        while rest_at < end and text[rest_at] in " \t\r":
            rest_at += 1
        if not _VARIABLE_NAME_RE.fullmatch(name):
            pos, line_no = end + 1, line_no + 1
            continue
        if rest_at < end and text[rest_at] == "=":
            value, after = _value(text, rest_at + 1)
            entries.append(Entry(section, subsection, name.lower(), value, line_no))
            line_no += text.count("\n", pos, after)
            pos = after + 1 if after < size and text[after] == "\n" else after
            line_no += 1 if pos > after else 0
            continue
        if rest_at >= end or text[rest_at] in "#;":
            entries.append(Entry(section, subsection, name.lower(), None, line_no))
        pos, line_no = end + 1, line_no + 1
    return entries


# ---- repositories and the files git reads for them -----------------------------------


def _read(path: Path, what: str) -> str | None:
    """The text of a config or attributes file, or None; a file over the cap is refused
    (reported as not read), never skipped in silence."""
    try:
        return read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
    except FileNotRead as exc:
        if exc.errno == errno.EFBIG:
            refuse(path, f"{what} larger than {CONFIG_MAX_BYTES:,} bytes, not read")
        return None
    except OSError:
        return None


@dataclasses.dataclass
class Repo:
    """A repository found in the tree.

    Attributes:
        worktree: The directory its files are checked out in.
        git_dir: Its git directory.
        own: Whether it is the project's own `<root>/.git` directory.
        in_own_git_dir: Whether its git directory sits inside the project's own `.git`
            (a submodule's `.git/modules/<name>`), which git writes, not the tree.
        via: How it was found, for the evidence.
        attributes: The attributes files git reads for its working tree.
    """

    worktree: Path
    git_dir: Path
    own: bool
    via: str
    in_own_git_dir: bool = False
    attributes: list[Path] = dataclasses.field(default_factory=list)


def _inside(path: Path, root: Path) -> Path | None:
    """`path` resolved, when it is inside `root` (resolved), else None."""
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        return None
    return resolved if resolved == root or root in resolved.parents else None


def _gitfile_target(gitfile: Path, root: Path) -> Path | None:
    """The git directory a `.git` file's `gitdir: <path>` names, when it is inside the
    project; relative paths resolve from the file's own directory."""
    try:
        text = read_text_capped(gitfile, _GITFILE_MAX_BYTES, errors="replace")
    except OSError:
        return None
    match = re.match(r"\s*gitdir:\s*(.+?)\s*$", text.splitlines()[0] if text else "")
    if match is None:
        return None
    target = Path(match.group(1))
    target = target if target.is_absolute() else gitfile.parent / target
    found = _inside(target, root)
    return found if found is not None and found.is_dir() else None


def _walk(root: Path) -> Iterator[tuple[Path, bool, list[str]]]:
    """`os.walk` of the project, skipping `_WALK_SKIP` and every `.git` directory: each
    directory, whether it holds a `.git` directory, and its file names."""
    for dirpath, dirnames, filenames in os.walk(root):
        has_git_dir = ".git" in dirnames
        dirnames[:] = [d for d in kept_dirs(dirpath, dirnames, root, _WALK_SKIP) if d != ".git"]
        yield Path(dirpath), has_git_dir, filenames


def find_repos(root: Path) -> list[Repo]:
    """Every repository in the tree, outermost first, each with its attributes files."""
    real_root = root.resolve()
    repos: list[Repo] = []
    attribute_files: list[Path] = []
    for directory, has_git_dir, filenames in _walk(root):
        dot = directory / ".git"
        if has_git_dir and not dot.is_symlink():
            git_dir = _inside(dot, real_root)
            if git_dir is not None:
                own = directory == root
                repos.append(Repo(directory, git_dir, own, "a .git directory"))
        elif ".git" in filenames and dot.is_file() and not dot.is_symlink():
            target = _gitfile_target(dot, real_root)
            if target is not None:
                shown = Path(os.path.relpath(target, real_root)).as_posix()
                own_git = real_root / ".git"
                repos.append(Repo(directory, target, False, f"a .git file naming {shown}",
                                  in_own_git_dir=own_git in target.parents))
        if ".gitattributes" in filenames:
            path = directory / ".gitattributes"
            if not path.is_symlink():
                attribute_files.append(path)
    # Each attributes file belongs to the innermost repository whose working tree holds it:
    # the nearest directory above it that is one, found by a walk up its own parents.
    by_worktree = {repo.worktree: repo for repo in repos}
    for path in attribute_files:
        for parent in path.parents:
            owner = by_worktree.get(parent)
            if owner is not None:
                owner.attributes.append(path)
                break
            if parent == root:
                break
    for repo in repos:
        info = repo.git_dir / "info" / "attributes"
        if info.is_file() and not info.is_symlink():
            repo.attributes.append(info)
    return sorted(repos, key=lambda repo: (len(repo.worktree.parts), str(repo.worktree)))


@dataclasses.dataclass
class Setting:
    """A variable with the file it came from."""

    entry: Entry
    file: Path
    included_by: str = ""


def _read_config(path: Path, root: Path, seen: set[Path], depth: int, included_by: str = "") -> list[Setting]:
    """The variables of one config file and, in place, of the files it includes."""
    real = _inside(path, root)
    if real is None or real in seen or depth > _MAX_INCLUDE_DEPTH or not real.is_file():
        return []
    seen.add(real)
    text = _read(real, "git config")
    if text is None:
        return []
    settings: list[Setting] = []
    for entry in parse_config(text):
        settings.append(Setting(entry, real, included_by))
        if entry.name == "path" and entry.value and (
            entry.section == "include" or (entry.section == "includeif" and entry.subsection is not None)
        ):
            if entry.value.startswith("~"):
                continue  # the user's home: outside the project
            target = Path(entry.value)
            target = target if target.is_absolute() else real.parent / target
            how = "include.path" if entry.section == "include" else f'includeIf "{entry.subsection}".path'
            shown = f"{how} in {relative_posix(real, root)}"
            settings.extend(_read_config(target, root, seen, depth + 1, shown))
    return settings


def repo_settings(repo: Repo, root: Path) -> list[Setting]:
    """Every variable git reads for `repo` from files inside the project, in git's order:
    the common config of a linked worktree, then its own `config` and `config.worktree`."""
    real_root = root.resolve()
    seen: set[Path] = set()
    files: list[Path] = []
    commondir = repo.git_dir / "commondir"
    if commondir.is_file():
        try:
            common = read_text_capped(commondir, _GITFILE_MAX_BYTES, errors="replace").strip()
        except OSError:
            common = ""
        if common:
            common_dir = Path(common) if Path(common).is_absolute() else repo.git_dir / common
            files.append(common_dir / "config")
    files += [repo.git_dir / "config", repo.git_dir / "config.worktree"]
    settings: list[Setting] = []
    for path in files:
        settings.extend(_read_config(path, real_root, seen, 0))
    return settings


# ---- attributes ------------------------------------------------------------------------


class Applied(NamedTuple):
    """An attributes line that gives a path a filter or diff driver."""

    file: Path
    line: int
    text: str


def _attribute_lines(path: Path) -> Iterator[tuple[int, str, list[str]]]:
    text = _read(path, "git attributes file")
    if text is None:
        return
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith('"'):
            close = line.find('"', 1)
            while close > 0 and line[close - 1] == "\\":
                close = line.find('"', close + 1)
            rest = line[close + 1:] if close > 0 else ""
            yield number, raw, [line[:close + 1]] + rest.split()
        else:
            yield number, raw, line.split()


def _driver(attr: str) -> tuple[str, str] | None:
    key, eq, value = attr.partition("=")
    return (key, value) if eq and value and key in ("filter", "diff") else None


def _macro_drivers(macros: dict[str, list[str]]) -> dict[str, frozenset[tuple[str, str]]]:
    """The drivers each macro gives, macros inside macros expanded; each macro is expanded
    once, so a macro used on every line costs its size once, not once per line."""
    done: dict[str, frozenset[tuple[str, str]]] = {}
    for name in macros:
        if name in done:
            continue
        # An explicit stack, not recursion: a chain of macros naming macros is as deep as
        # the file is long.
        stack: list[tuple[str, int]] = [(name, 0)]
        active = {name}
        gathered: dict[str, set[tuple[str, str]]] = {name: set()}
        while stack:
            current, index = stack.pop()
            attrs = macros[current]
            while index < len(attrs):
                attr = attrs[index]
                index += 1
                driver = _driver(attr)
                if driver is not None:
                    gathered[current].add(driver)
                elif attr in done:
                    gathered[current].update(done[attr])
                elif attr in macros and attr not in active:
                    stack.append((current, index))
                    stack.append((attr, 0))
                    active.add(attr)
                    gathered[attr] = set()
                    break
            else:
                done[current] = frozenset(gathered.pop(current))
                active.discard(current)
                if stack:
                    gathered[stack[-1][0]].update(done[current])
    return done


def applied_drivers(repo: Repo) -> dict[tuple[str, str], Applied]:
    """`(attribute, driver) -> the first line applying it`, for `filter` and `diff`, macros
    expanded. A macro (`[attr]name ...`) counts only in a top-level attributes file, as
    gitattributes(5) says."""
    top = {repo.worktree / ".gitattributes", repo.git_dir / "info" / "attributes"}
    macros: dict[str, list[str]] = {}
    lines: list[tuple[Path, int, str, list[str]]] = []
    for path in repo.attributes:
        for number, raw, tokens in _attribute_lines(path):
            if tokens[0].startswith("[attr]"):
                if path in top:
                    macros[tokens[0][len("[attr]"):]] = tokens[1:]
                continue
            lines.append((path, number, raw.strip(), tokens[1:]))
    expanded = _macro_drivers(macros)
    found: dict[tuple[str, str], Applied] = {}
    used: set[str] = set()  # a macro's drivers are set by the first line using it
    for path, number, raw, attrs in lines:
        for attr in attrs:
            driver = _driver(attr)
            if driver is not None:
                found.setdefault(driver, Applied(path, number, raw[:200]))
            elif attr in expanded and attr not in used:
                used.add(attr)
                for one in sorted(expanded[attr]):
                    found.setdefault(one, Applied(path, number, raw[:200]))
    return found


# ---- the rule --------------------------------------------------------------------------


def _watchman_samples() -> list[bytes]:
    """Git's own `fsmonitor-watchman.sample`, from the templates of the git on PATH (found
    without running it), and from the usual install prefixes."""
    candidates: list[Path] = []
    git = shutil.which("git")
    if git:
        prefix = Path(os.path.realpath(git)).parent.parent
        candidates.append(prefix / "share" / "git-core" / "templates" / "hooks")
    for base in ("/usr", "/usr/local", "/opt/homebrew", "/Library/Developer/CommandLineTools/usr",
                 "/Applications/Xcode.app/Contents/Developer/usr"):
        candidates.append(Path(base) / "share" / "git-core" / "templates" / "hooks")
    samples: list[bytes] = []
    for hooks in candidates:
        try:
            data = read_bytes_capped(hooks / "fsmonitor-watchman.sample", 65_536)
        except OSError:
            continue
        if data not in samples:
            samples.append(data)
    return samples


def _is_watchman_sample(value: str, repo: Repo, samples: list[bytes]) -> bool:
    """`core.fsmonitor` naming the repository's own `hooks/fsmonitor-watchman`, whose bytes
    are git's sample: the documented setup, which runs only Watchman."""
    path = Path(value.strip())
    path = path if path.is_absolute() else repo.worktree / path
    try:
        if path.name != "fsmonitor-watchman" or path.resolve() != (repo.git_dir / "hooks" / path.name).resolve():
            return False
    except (OSError, RuntimeError):
        return False
    try:
        data = read_bytes_capped(path, 65_536)
    except OSError:
        return False
    return data in samples


def _describe(setting: Setting, shown: str) -> str:
    entry = setting.entry
    head = entry.section if entry.subsection is None else f'{entry.section} "{entry.subsection}"'
    where = f" (read through {setting.included_by})" if setting.included_by else ""
    return f"{shown}{where}: [{head}] {entry.name} = {entry.value!r}"


class _Names:
    """Each file's path relative to the resolved root, worked out once per file: a tree
    of thousands of settings in one file costs one `resolve()`, not one per finding."""

    def __init__(self, real_root: Path) -> None:
        self.real_root = real_root
        self._names: dict[Path, str] = {}

    def __call__(self, path: Path) -> str:
        name = self._names.get(path)
        if name is None:
            name = self._names[path] = _shown(path, self.real_root)
        return name


def _which(repo: Repo, names: _Names) -> str:
    if repo.own:
        return "the project's own repository"
    return f"the repository at {names(repo.worktree) or '.'}/ ({repo.via})"


def _finding(setting: Setting, repo: Repo, which: str, names: _Names, runs: str,
             applied: Applied | None) -> Finding:
    shown = names(setting.file)
    evidence = f"{_describe(setting, shown)} in {which}; git runs it on {runs}"
    if applied is not None:
        evidence += f", applied by {names(applied.file)} line {applied.line} ({applied.text})"
    finding = make_finding(RULE, shown, evidence, setting.entry.line)
    # The project's own git directory is the developer's (and git's); any other the tree
    # itself planted, where no developer looks.
    if repo.own or repo.in_own_git_dir:
        return finding
    return dataclasses.replace(finding, severity=Severity.CRITICAL)


def _repo_findings(
    repo: Repo, root: Path, samples: list[bytes] | None, scanned: set[str]
) -> tuple[list[Finding], list[bytes] | None]:
    settings = repo_settings(repo, root)
    names = _Names(root.resolve())
    scanned.update(names(setting.file) for setting in settings)
    if not settings:
        return [], samples
    applied = applied_drivers(repo) if repo.attributes else {}
    which = _which(repo, names)
    findings: list[Finding] = []
    for setting in settings:
        entry, value = setting.entry, setting.entry.value
        if value is None or not value.strip():
            continue
        if entry.section == "core" and entry.subsection is None and entry.name == "fsmonitor":
            if value.strip().lower() in _BOOLEANS:
                continue
            if samples is None:
                samples = _watchman_samples()
            if _is_watchman_sample(value, repo, samples):
                continue
            findings.append(_finding(setting, repo, which, names, "git status, git diff and every command that "
                                     "refreshes the index", None))
        elif entry.section == "filter" and entry.subsection and entry.name in _FILTER_KEYS:
            if entry.subsection == "lfs" and value.strip().startswith("git-lfs"):
                continue
            hit = applied.get(("filter", entry.subsection))
            if hit is not None:
                findings.append(_finding(setting, repo, which, names, "git status and git diff for the files "
                                         f"filter={entry.subsection} covers", hit))
        elif entry.section == "diff" and entry.subsection and entry.name in _DIFF_KEYS:
            hit = applied.get(("diff", entry.subsection))
            if hit is not None:
                findings.append(_finding(setting, repo, which, names, "git diff and git log -p for the files "
                                         f"diff={entry.subsection} covers", hit))
        elif entry.section == "diff" and entry.subsection is None and entry.name == "external":
            findings.append(_finding(setting, repo, which, names, "git diff and git log -p", None))
    return findings, samples


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """AAK-GIT-CONFIG-EXEC-001 on every git config the tree holds.

    Args:
        project_root: The project root.

    Returns:
        The findings, and the config files read (relative to the root).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    samples: list[bytes] | None = None
    real_root = project_root.resolve()
    reported: set[tuple[str, int | None]] = set()
    for repo in find_repos(project_root):
        repo_findings, samples = _repo_findings(repo, project_root, samples, scanned)
        # A file two repositories read (a linked worktree's common config, an include they
        # share) is reported once, for the first repository that reads it.
        for finding in repo_findings:
            if (finding.file_path, finding.line_number) not in reported:
                reported.add((finding.file_path, finding.line_number))
                findings.append(finding)
        scanned.update(_shown(path, real_root) for path in repo.attributes)
    return findings, scanned


def _shown(path: Path, real_root: Path) -> str:
    resolved = _inside(path, real_root)
    return relative_posix(resolved, real_root) if resolved is not None else path.name
