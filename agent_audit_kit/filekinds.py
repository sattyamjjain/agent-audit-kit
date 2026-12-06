"""What kind of file a path names, for the tools that act on one file at a time.

`aak check-file`, `aak scan --stdin --as`, the config-gate hooks and the editor
diagnostics are handed one path, not a project. They classify it here first, then
run only the scanners that read that kind (`scanner_surfaces.modules_for`).

The agent rows come from `surfaces.CLIENTS`, the per-client surface table, through
`surfaces.FILEKIND_OF`, so a client path is written once, in that table; this module
spells only the generic files no client owns (manifests, lockfiles, workflows,
source code). A path is matched the way `surfaces.is_agent_surface` matches it: at
the project root or below any directory, so `sub/.claude/settings.json` is still
recognised as a Claude Code settings file. Whether a scanner reads it there is a
second question, answered by the rows' `readers` at the root (`FileKind.readers`):
recognised is not judged.

Matching is per path segment, never a regular expression over the whole path, so a
path costs time linear in its length whatever it holds. A segment longer than
`MAX_SEGMENT` characters, which no file system allows, classifies as `other`.

Imports are stdlib and `surfaces` only, so a hook or the editor can classify a path
before the engine and its scanners load.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from agent_audit_kit import surfaces

__all__ = [
    "AGENT_SURFACE_KINDS",
    "FileKind",
    "GENERIC_ROWS",
    "KINDS",
    "MAX_SEGMENT",
    "OTHER",
    "classify",
    "classify_absolute",
    "normalise",
]

OTHER = "other"

#: Every file kind. The agent kinds come first; `surfaces.FILEKIND_OF` maps every
#: client row onto one of them.
KINDS: tuple[str, ...] = (
    "mcp-config",
    "agent-settings",
    "codex-config",
    "hooks",
    "skill",
    "instruction",
    "plugin-manifest",
    "marketplace",
    "agent-card",
    "server-card",
    "ide-task",
    "aak-config",
    "editor-extensions",
    "package-manifest",
    "lockfile",
    "ci-workflow",
    "container",
    "openapi",
    "env-file",
    "certificate",
    "server-config",
    "source-python",
    "source-js",
    "source-rust",
    "source-go",
    "source-jvm",
    "source-other",
    "config-file",
    OTHER,
)

#: The kinds the config gate, the editor and the SessionStart summary act on: the
#: files that configure an agent or speak to one.
AGENT_SURFACE_KINDS: frozenset[str] = frozenset({
    "mcp-config", "agent-settings", "codex-config", "hooks", "skill", "instruction", "plugin-manifest",
    "marketplace", "agent-card", "server-card", "ide-task", "aak-config",
})

#: When one path matches rows of several kinds (`.gemini/settings.json` holds MCP
#: servers, settings and hooks), the first kind here wins.
_PRECEDENCE: tuple[str, ...] = (
    "codex-config", "agent-settings", "hooks", "mcp-config", "server-card", "marketplace", "plugin-manifest",
    "skill", "agent-card", "ide-task", "instruction", "editor-extensions",
)

#: The longest path segment classified; a longer one is `other`. File systems cap a
#: name at 255 bytes, so only content checked under a made-up name gets here.
MAX_SEGMENT = 255

#: The files no client row owns, as `(glob, kind)`, matched at any depth in this
#: order after every client row. A glob is the table's: an exact name, `*` inside a
#: name, one `**` segment.
GENERIC_ROWS: tuple[tuple[str, str], ...] = (
    (".agent-audit-kit.yml", "aak-config"),
    (".agent-audit-kit.yaml", "aak-config"),
    (".agent-audit-kit/tool-pins.json", "aak-config"),
    (".github/workflows/*.yml", "ci-workflow"),
    (".github/workflows/*.yaml", "ci-workflow"),
    (".gitlab-ci.yml", "ci-workflow"),
    ("Dockerfile", "container"),
    ("Dockerfile.*", "container"),
    ("*.dockerfile", "container"),
    ("Containerfile", "container"),
    ("docker-compose*.yml", "container"),
    ("docker-compose*.yaml", "container"),
    ("compose*.yml", "container"),
    ("compose*.yaml", "container"),
    ("package-lock.json", "lockfile"),
    ("npm-shrinkwrap.json", "lockfile"),
    ("pnpm-lock.yaml", "lockfile"),
    ("yarn.lock", "lockfile"),
    ("bun.lock", "lockfile"),
    ("uv.lock", "lockfile"),
    ("poetry.lock", "lockfile"),
    ("Pipfile.lock", "lockfile"),
    ("Cargo.lock", "lockfile"),
    ("go.sum", "lockfile"),
    ("packages.lock.json", "lockfile"),
    ("gradle.lockfile", "lockfile"),
    ("*.lockfile", "lockfile"),
    ("*.dist-info/METADATA", "lockfile"),
    ("Gemfile.lock", "lockfile"),
    ("composer.lock", "lockfile"),
    ("Package.resolved", "lockfile"),
    ("package.json", "package-manifest"),
    ("pyproject.toml", "package-manifest"),
    ("*requirements*.txt", "package-manifest"),
    ("setup.cfg", "package-manifest"),
    ("Pipfile", "package-manifest"),
    ("go.mod", "package-manifest"),
    ("Cargo.toml", "package-manifest"),
    ("pom.xml", "package-manifest"),
    ("build.gradle", "package-manifest"),
    ("build.gradle.kts", "package-manifest"),
    ("*.versions.toml", "package-manifest"),
    ("*.csproj", "package-manifest"),
    ("*.fsproj", "package-manifest"),
    ("*.vbproj", "package-manifest"),
    ("Gemfile", "package-manifest"),
    ("composer.json", "package-manifest"),
    ("Package.swift", "package-manifest"),
    ("packages.config", "package-manifest"),
    ("Directory.Packages.props", "package-manifest"),
    (".nvmrc", "package-manifest"),
    (".node-version", "package-manifest"),
    (".python-version", "package-manifest"),
    (".tool-versions", "package-manifest"),
    ("openapi*.json", "openapi"),
    ("openapi*.yaml", "openapi"),
    ("openapi*.yml", "openapi"),
    ("*.openapi.yaml", "openapi"),
    ("*.openapi.json", "openapi"),
    ("swagger*.json", "openapi"),
    ("swagger*.yaml", "openapi"),
    (".env", "env-file"),
    (".env.*", "env-file"),
    ("*.env", "env-file"),
    ("*.pem", "certificate"),
    ("*.crt", "certificate"),
    ("*.cer", "certificate"),
    ("*.key", "certificate"),
    # The names `pq_server_config` and `mcp_db_login_auth` read as server configs.
    ("sshd_config*", "server-config"),
    ("ssh_config*", "server-config"),
    ("sshd_config.d/*", "server-config"),
    ("ssh_config.d/*", "server-config"),
    (".ssh/config", "server-config"),
    ("nginx*", "server-config"),
    ("openssl*", "server-config"),
    ("haproxy*", "server-config"),
    ("Caddyfile*", "server-config"),
    ("*.caddyfile", "server-config"),
    ("*.caddy", "server-config"),
    ("*.conf", "server-config"),
    ("*.conf.*", "server-config"),
    ("*.cnf", "server-config"),
    ("*.cfg", "server-config"),
    ("*.py", "source-python"),
    ("*.pth", "source-python"),
    ("*.js", "source-js"),
    ("*.mjs", "source-js"),
    ("*.cjs", "source-js"),
    ("*.jsx", "source-js"),
    ("*.ts", "source-js"),
    ("*.mts", "source-js"),
    ("*.cts", "source-js"),
    ("*.tsx", "source-js"),
    ("*.vue", "source-js"),
    ("*.svelte", "source-js"),
    ("*.html", "source-js"),
    ("*.htm", "source-js"),
    ("*.rs", "source-rust"),
    ("*.go", "source-go"),
    ("*.java", "source-jvm"),
    ("*.kt", "source-jvm"),
    ("*.kts", "source-jvm"),
    ("*.cs", "source-other"),
    ("*.php", "source-other"),
    ("*.rb", "source-other"),
    ("*.swift", "source-other"),
    ("*.sh", "source-other"),
    ("*.bash", "source-other"),
    ("*.zsh", "source-other"),
    ("*.ps1", "source-other"),
    ("*.sql", "source-other"),
    # Last: any other JSON, YAML or TOML file, which the image, SDK-schema and
    # structured server-config readers read by content, not by name.
    ("*.json", "config-file"),
    ("*.jsonc", "config-file"),
    ("*.yml", "config-file"),
    ("*.yaml", "config-file"),
    ("*.toml", "config-file"),
)


@dataclass(frozen=True)
class FileKind:
    """What one path is.

    Attributes:
        kind: One of `KINDS`.
        client: The display name of the client whose row named the path, or None
            for a generic file, a format several clients share, or `other`.
        scope: `project`, or `user` for a file in the user's home.
        twin: For a user file, the project path of the same format (`~/.cursor/mcp.json`
            is `.cursor/mcp.json`); None when it has none or for a project file.
        pattern: The table or generic glob that decided the kind, "" for `other`.
        readers: The scanner modules the client rows name for this path at the
            project root, empty when no row reads it there (a generic kind's
            readers are `scanner_surfaces.modules_for(kind)`, not these).
        unread: For each row naming the path that no scanner reads yet,
            `"<client>: <why>"`, from the row's `not_read_reason`.
        source: What decided the kind: `client` (a row of `surfaces.CLIENTS`),
            `extra` (`surfaces.EXTRA_PROJECT_SURFACES`, formats no scanner reads as
            a client file yet), `generic` (`GENERIC_ROWS`), or "" for `other`.
    """

    kind: str
    client: str | None = None
    scope: str = "project"
    twin: str | None = None
    pattern: str = ""
    readers: tuple[str, ...] = ()
    unread: tuple[str, ...] = ()
    source: str = ""

    @property
    def agent_surface(self) -> bool:
        """Whether the kind is one the gate, the editor and SessionStart act on."""
        return self.kind in AGENT_SURFACE_KINDS


# ---- Segment globs -----------------------------------------------------------------


class _Glob:
    """One segment of a glob: an exact name or `*` inside a name, matched in linear time."""

    __slots__ = ("exact", "pieces")

    def __init__(self, text: str) -> None:
        self.exact = text if "*" not in text else None
        self.pieces = tuple(text.split("*"))

    def match(self, name: str) -> bool:
        if self.exact is not None:
            return name == self.exact
        first, *middle, last = self.pieces
        if len(name) < len(first) + len(last) or not name.startswith(first) or not name.endswith(last):
            return False
        at, stop = len(first), len(name) - len(last)
        for piece in middle:
            if not piece:
                continue
            found = name.find(piece, at, stop)
            if found < 0:
                return False
            at = found + len(piece)
        return True


class _Pattern:
    """A table or generic glob as segment globs: `head`, then any number of
    directories when the glob has a `**` segment, then `tail`."""

    __slots__ = ("text", "head", "tail", "deep", "dir_component")

    def __init__(self, text: str) -> None:
        self.text = text
        parts = text.split("/")
        if "**" in parts:
            at = parts.index("**")
            self.head = tuple(_Glob(p) for p in parts[:at])
            self.tail = tuple(_Glob(p) for p in parts[at + 1:])
            self.deep = True
        else:
            self.head = tuple(_Glob(p) for p in parts)
            self.tail = ()
            self.deep = False
        # A glob naming a directory as well as a file (`.claude/settings.json`,
        # `.claude/rules/**/*.md`) says where the project root is; `**/SKILL.md`
        # and `*.py` do not.
        self.dir_component = len(self.head) + len(self.tail) > 1 or (self.deep and bool(self.head))

    def _ends_with_tail(self, segs: list[str]) -> bool:
        n = len(self.tail)
        return len(segs) >= n and all(g.match(s) for g, s in zip(self.tail, segs[len(segs) - n:]))

    def _head_at(self, segs: list[str], at: int) -> bool:
        return all(g.match(segs[at + i]) for i, g in enumerate(self.head))

    def rooted(self, segs: list[str]) -> bool:
        """Whether the path, relative to the root, is this glob's path at the root."""
        if not self.deep:
            return len(segs) == len(self.head) and self._head_at(segs, 0)
        if len(segs) < len(self.head) + len(self.tail) or not self._ends_with_tail(segs):
            return False
        return self._head_at(segs, 0)

    def anywhere(self, segs: list[str], index: Mapping[str, list[int]]) -> bool:
        """Whether the path is this glob's path at the root or below any directory."""
        if not self.deep:
            n = len(self.head)
            return len(segs) >= n and self._head_at(segs, len(segs) - n)
        if not self._ends_with_tail(segs):
            return False
        if not self.head:
            return True
        last = len(segs) - len(self.tail) - len(self.head)
        first = self.head[0]
        # Start only where the head's first segment can match: by name for an exact
        # one (an index built once per path), at every segment otherwise.
        starts: Iterable[int] = index.get(first.exact, ()) if first.exact is not None else range(last + 1)
        return any(at <= last and self._head_at(segs, at) for at in starts)


# ---- The rows --------------------------------------------------------------------


@dataclass(frozen=True)
class _Row:
    pattern: _Pattern
    kind: str
    client: str | None
    readers: tuple[str, ...]
    unread: str
    dialect: str


def _client_names() -> dict[str, str | None]:
    return {c.id: (None if c.status == "format" else c.name) for c in surfaces.CLIENTS}


def _agent_rows() -> tuple[_Row, ...]:
    names = _client_names()
    out: list[_Row] = []
    for surface in surfaces.rows(scope="project"):
        if surface.dialect == "rules-dir":
            # A directory, listed as one: the files inside are other rows' business.
            continue
        reason = f"{names[surface.client] or surface.client}: {surface.not_read_reason}" if not surface.readers else ""
        out.append(_Row(
            _Pattern(surface.pattern), surfaces.filekind_of(surface), names[surface.client],
            surface.readers, reason, surface.dialect,
        ))
    return tuple(out)


_AGENT_ROWS = _agent_rows()
_GENERIC = tuple(_Row(_Pattern(glob), kind, None, (), "", "") for glob, kind in GENERIC_ROWS)

#: `surfaces.EXTRA_PROJECT_SURFACES` as `(kind, regex, segments)`: an anchored regex
#: is searched in the path's last `segments` segments only (the slashes it can span),
#: so its `[^/]*` runs stay inside one bounded segment; 0 means the whole path, for a
#: regex with no quantifier.
_EXTRA: tuple[tuple[str, re.Pattern[str], int], ...] = tuple(
    (surfaces.FILEKIND_OF[kind], re.compile(regex), regex.count("/") if regex.endswith("$") else 0)
    for kind, regex in surfaces.EXTRA_PROJECT_SURFACES
)


def normalise(path: str) -> str:
    """`path` as a POSIX path relative to a root: separators as `/`, no `./` or empty segments."""
    text = path.replace(os.sep, "/") if os.sep != "/" else path
    return "/".join(seg for seg in text.split("/") if seg not in ("", "."))


def _segments(path: str) -> list[str] | None:
    segs = normalise(path).split("/")
    if not segs or segs == [""] or any(len(s) > MAX_SEGMENT for s in segs):
        return None
    return segs


def _index(segs: list[str]) -> dict[str, list[int]]:
    index: dict[str, list[int]] = {}
    for i, seg in enumerate(segs):
        index.setdefault(seg, []).append(i)
    return index


#: MCP dialects whose file is first of all a server map, though a row may also read
#: settings in it (auto-approve keys in `.kiro/settings/mcp.json` or `opencode.json`):
#: such a file is `mcp-config`, where a settings file that also holds servers
#: (`.gemini/settings.json`, `.vscode/settings.json`) is `agent-settings`.
_SERVER_MAP_DIALECTS: frozenset[str] = surfaces.MCP_SERVER_DIALECTS - frozenset({
    "gemini-settings", "vscode-settings", "zed-settings", "amp-settings", "codex-toml", "gemini-extension",
})


def _best(rows: Iterable[_Row]) -> str:
    matched = list(rows)
    present = {row.kind for row in matched}
    if "mcp-config" in present and "codex-config" not in present and any(
        row.kind == "mcp-config" and row.dialect in _SERVER_MAP_DIALECTS for row in matched
    ):
        return "mcp-config"
    return next(k for k in _PRECEDENCE if k in present)


def classify(rel_posix: str) -> FileKind:
    """The kind of the file at `rel_posix`, a path relative to a project root.

    Every client row of `surfaces.CLIENTS` is tried, then `surfaces.EXTRA_PROJECT_SURFACES`,
    then `GENERIC_ROWS`. Of the client rows that match, the kind first in
    `_PRECEDENCE` wins (a server map's own dialect keeps it `mcp-config`), and the
    most specific of its rows (the longest literal glob) names the client. A separator may be `\\`.

    Args:
        rel_posix: The path below the project root.

    Returns:
        The `FileKind`; `other` when nothing matches.
    """
    segs = _segments(rel_posix)
    if segs is None:
        return FileKind(OTHER)
    index = _index(segs)
    matched = [row for row in _AGENT_ROWS if row.pattern.anywhere(segs, index)]
    if matched:
        kind = _best(matched)
        own = sorted(
            (row for row in matched if row.kind == kind),
            key=lambda row: -len(row.pattern.text.replace("*", "")),
        )
        at_root = [row for row in matched if row.pattern.rooted(segs)]
        readers = tuple(dict.fromkeys(r for row in at_root for r in row.readers))
        unread = tuple(dict.fromkeys(row.unread for row in at_root if row.unread))
        return FileKind(
            kind, own[0].client, pattern=own[0].pattern.text, readers=readers, unread=unread, source="client",
        )
    for kind, regex, span in _EXTRA:
        text = "/".join(segs[-span:]) if span else "/".join(segs)
        if regex.search(text):
            return FileKind(kind, pattern=regex.pattern, source="extra")
    for row in _GENERIC:
        if row.pattern.anywhere(segs, index):
            return FileKind(row.kind, pattern=row.pattern.text, source="generic")
    return FileKind(OTHER)


def roots_the_path(rel_posix: str) -> bool:
    """Whether the glob that classified `rel_posix` names a directory as well as a
    file (`.claude/settings.json`, not `*.py`) and matches it at the root, so the
    directory above that glob is a project root (`fastpath.find_project_root`)."""
    segs = _segments(rel_posix)
    if segs is None:
        return False
    rows = (*_AGENT_ROWS, *_GENERIC)
    return any(row.pattern.dir_component and row.pattern.rooted(segs) for row in rows)


# ---- Files in the user's home ----------------------------------------------------------


def _abs_segments(path: object) -> list[str]:
    """An absolute path's segments in POSIX form, without the root (`/`) segment."""
    parts = list(PurePosixPath(Path(str(path)).as_posix()).parts)
    return parts[1:] if parts and parts[0] == "/" else parts


def _anchor_dir(anchor: str, os_name: str, env: Mapping[str, str], home: Path) -> list[str] | None:
    base = surfaces.expand(anchor, os_name=os_name, env=env, home=home)
    return None if base is None else _abs_segments(base)


def classify_absolute(
    path: Path,
    home: Path,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[str, FileKind] | None:
    """The kind of a file in the user's home, and the project path it is checked as.

    A user file is checked as its project twin: the project row of the same format
    at the same place below the root (`~/.cursor/mcp.json` is `.cursor/mcp.json`,
    `$CODEX_HOME/config.toml` is `.codex/config.toml`, where the anchor points with
    no variable set). A user file whose format has no project row (`~/.claude.json`,
    whose servers nest under `projects.<path>`) has no twin: `aak scan
    --include-user-config` judges it.

    Args:
        path: The file, absolute.
        home: The user's home directory.
        env: The environment the anchors read; `os.environ` by default.

    Returns:
        `(project path, kind)`, the project path being the twin, or "" when there
        is none; None when no user row names the file.
    """
    env = os.environ if env is None else env
    os_name = surfaces.current_os()
    target = _abs_segments(path)
    home_segs = _abs_segments(home)
    names = _client_names()
    for surface in surfaces.rows(scope="user", os_name=os_name):
        expanded = surfaces.expand(surface.pattern, os_name=os_name, env=env, home=home)
        if expanded is None or not _Pattern("/".join(_abs_segments(expanded))).rooted(target):
            continue
        anchor = surface.pattern.partition("/")[0]
        twin = ""
        actual = _anchor_dir(anchor, os_name, env, home) if anchor in surfaces.ANCHORS else None
        default = _anchor_dir(anchor, os_name, {}, home) if anchor in surfaces.ANCHORS else None
        if actual is not None and default is not None and default[: len(home_segs)] == home_segs:
            candidate = default[len(home_segs):] + target[len(actual):]
            if any(
                s.dialect == surface.dialect and _Pattern(s.pattern).rooted(candidate)
                for s in surfaces.rows(scope="project")
            ):
                twin = "/".join(candidate)
        if twin:
            inner = classify(twin)
            return twin, FileKind(
                inner.kind, names[surface.client], "user", twin, surface.pattern, inner.readers, inner.unread,
                "client",
            )
        return "", FileKind(
            surfaces.filekind_of(surface), names[surface.client], "user", None, surface.pattern, source="client",
        )
    return None
