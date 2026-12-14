"""Check one file, or content not yet written, with only the scanners that read its kind.

`aak check-file PATH` and `aak scan --stdin --as PATH` land here, and so will the
MCP server, the config-gate hooks and the editor diagnostics. A full scan walks the
whole project and imports every scanner; most of a one-file check's cost would be
those imports. So:

1. The path is classified (`filekinds.classify`) relative to its project root
   (`find_project_root`, or the root the caller names).
2. The file, or the content handed in, is written at the same relative path inside a
   private temporary directory: the shadow root. Beside it go the files the target
   is judged with: `CONTEXT_FILES`, the manifests and lockfiles of each directory
   from the root down to the file for code and dependency files
   (`DEPENDENCY_CONTEXT_KINDS`), the root MCP server maps and Claude Code settings
   for agent files (`AGENT_CONTEXT_KINDS`), the task files beside an IDE task file,
   and the bundle around a skill or a plugin, capped (`BUNDLE_MAX_FILES`,
   `BUNDLE_MAX_BYTES`, `BUNDLE_MAX_DEPTH`). The shadow root repeats the last
   `MIRROR_DEPTH` names of the real root's path, which a few scanners read.
3. Only the scanner modules that read that kind run (`scanner_surfaces.modules_for`),
   through the same `engine.run_scan` path, so a finding carries the relative path
   and line a full scan gives it. No scanner signature changes.
4. The findings on the target are kept (the context files are context only), with
   every incomplete-run finding, and the shadow root is removed.

Rules a one-file check cannot decide, because they compare the target with files it
does not copy, are listed in `CROSS_FILE` and not run; the report names the ones the
selected scanners own (`FileCheck.cross_file_rules`). `tests/test_scanner_surfaces.py`
and `tests/test_check_file.py` hold the rest to a full scan: on every fixture file
compared, a check gives the `(rule, line)` set a scan of the same root gives that
file, apart from those rules.

Nothing here reads the network: the one scanner that can fetch (`mcp_server_card`,
under `AAK_FETCH_SERVER_CARD_URL`) is told not to for the length of a check.
"""

from __future__ import annotations

import dataclasses
import os
import shutil
import stat
import tempfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

from agent_audit_kit import filekinds, scanner_surfaces
from agent_audit_kit.models import SCANNER_FAIL_RULE_ID, ScanResult

__all__ = [
    "AGENT_CONTEXT_KINDS",
    "BUNDLE_MAX_BYTES",
    "BUNDLE_MAX_DEPTH",
    "BUNDLE_MAX_FILES",
    "CONTENT_MAX_BYTES",
    "CONTEXT_FILES",
    "CROSS_FILE",
    "CROSS_FILE_RULES",
    "CrossFileRule",
    "DEPENDENCY_CONTEXT_KINDS",
    "FILE_MAX_BYTES",
    "FileCheck",
    "FileCheckError",
    "MIRROR_DEPTH",
    "PARTIAL_RULES",
    "check_file",
    "check_files",
    "find_project_root",
    "kind_of",
]

#: Files copied beside the target from the real root when present, for every kind:
#: the project's own config (some scanners read keys of their own there),
#: `.gitignore` (`secret_exposure` and `mcp_cve_pins_2026_07` read it) and the tool
#: pins `pin_drift` compares MCP configs with (`pinning.PIN_FILE`).
CONTEXT_FILES: tuple[str, ...] = (".agent-audit-kit.yml", ".gitignore", ".agent-audit-kit/tool-pins.json")

#: Kinds whose check also copies the dependency manifests and lockfiles (the files
#: `filekinds` calls `package-manifest` or `lockfile`) of the root and of each
#: directory down to the file: rules on code and on manifests ask whether the
#: project declares an MCP SDK, which release the nearest lockfile resolves, or
#: whether there is a lockfile at all.
DEPENDENCY_CONTEXT_KINDS: frozenset[str] = frozenset({
    "source-python", "source-js", "source-rust", "source-go", "source-jvm", "source-other",
    "package-manifest", "lockfile", "container", "config-file", "ci-workflow", "server-config",
})

#: Kinds whose check also copies the root MCP server maps (`surfaces.mcp_server_configs`)
#: and Claude Code's project settings: a settings file's server allowlist, a subagent's
#: inherited servers and the tool pins are judged against the servers configured.
AGENT_CONTEXT_KINDS: frozenset[str] = frozenset({"agent-settings", "instruction", "hooks", "aak-config", "skill"})

#: How many trailing names of the project root's own path the shadow root repeats:
#: a few rules read the directories the root sits in (a `site-packages` root, a
#: `ProgramData` path), so the copy sits in directories of the same names.
MIRROR_DEPTH = 4

#: The most files, bytes and directory levels copied from a skill's or a plugin's
#: bundle. Past them the check still runs, without the files left out.
BUNDLE_MAX_FILES = 200
BUNDLE_MAX_BYTES = 4 * 1024 * 1024
BUNDLE_MAX_DEPTH = 4

#: The largest content (`--stdin`) a check takes: the largest file any reader reads
#: (`_helpers.MANIFEST_MAX_BYTES`). Larger content is refused before anything is written.
CONTENT_MAX_BYTES = 2_000_000

#: The largest file on disk a check copies: the largest any reader opens (an MCP
#: Bundle archive, `_mcp_dialects.BUNDLE_MAX_BYTES`). A reader still applies its own cap.
FILE_MAX_BYTES = 256 * 1024 * 1024


class CrossFileRule(NamedTuple):
    """A rule that can need a file a one-file check does not copy.

    Attributes:
        module: The scanner module that owns it.
        reason: What other file it reads, as the docs page states it.
        partial: True for a rule a check still runs: on its own the file gives the
            findings it gives in a full scan, and a finding that needs the other
            file is missed. False for a rule a check does not run, because the
            other file can also take a finding away (a guard found elsewhere) or
            the rule is about the set of files as a whole.
    """

    module: str
    reason: str
    partial: bool = False


#: The rules a one-file check cannot fully decide, each with its module and reason.
#: Found by comparing `check_file` with a full scan on every fixture file, each judged
#: under every directory above it too (`scripts/derive_scanner_surfaces.py --parity
#: --every-root`); `docs/check-file.md` lists them.
CROSS_FILE: dict[str, CrossFileRule] = {
    "AAK-COMPOSE-001": CrossFileRule("composition", "chains the capabilities of every skill and MCP server in the project"),
    "AAK-COMPOSE-002": CrossFileRule("composition", "chains the capabilities of every skill and MCP server in the project"),
    "AAK-COMPOSE-003": CrossFileRule("composition", "chains the capabilities of every skill and MCP server in the project"),
    "AAK-AGENT-COMPOSE-001": CrossFileRule("skill_composition", "unions the capabilities of every skill in the project"),
    "AAK-AGENT-COMPOSE-002": CrossFileRule(
        "session_splice", "follows tool arguments across a session transcript and the servers it calls",
    ),
    "AAK-TOXICFLOW-001": CrossFileRule(
        "toxic_flow", "pairs a source tool with a sink tool across every MCP server and tool file in the project",
    ),
    "AAK-TOOL-NEAR-DUPLICATE-001": CrossFileRule(
        "mcp_tool_names", "compares tool names across every MCP server the project configures",
    ),
    "AAK-HOOK-FAILOPEN-001": CrossFileRule(
        "agent_gates", "judges the script a hook runs, which can be any file in the project",
    ),
    "AAK-HOOK-MISSING-BLOCKS-001": CrossFileRule(
        "agent_gates", "looks for the script a hook runs, which can be any file in the project",
    ),
    "AAK-ADMT-001": CrossFileRule(
        "admt_documentation", "looks for the developer documentation (a model card) anywhere in the project",
    ),
    "AAK-EU-AI-ACT-ART15-LOCALE-001": CrossFileRule(
        "eu_ai_act_art15_locale", "looks for per-locale evaluation files anywhere in the project",
    ),
    "AAK-DNS-REBIND-001": CrossFileRule(
        "dns_rebind", "stands down when any Python module of the project sets a Host-header allow-list",
    ),
    "AAK-MCP-SAMPLING-001": CrossFileRule(
        "mcp_sampling_capability", "stands down when a consent or elicitation guard is anywhere in the project",
    ),
    "AAK-CLAUDE-WIN-001": CrossFileRule(
        "agent_config", "stands down when an ACL-hardening script sits beside the managed settings file",
    ),
    "AAK-GUARDRAIL-001": CrossFileRule(
        "guardrail_config", "reads the rails a NeMo Guardrails config keeps in the files beside it",
    ),
    "AAK-CUSTOMER-AI-002": CrossFileRule(
        "customer_ai", "stands down when any MCP config, agent card or Python tool of the project names a handoff to a person",
    ),
    # Run, on the file alone.
    "AAK-PERM-ASK-BYPASS-001": CrossFileRule(
        "agent_gates", "also reads the README and scripts for a launch line that turns bypass mode on", True,
    ),
    "AAK-MCP-HEADER-CLASS-001": CrossFileRule(
        "mcp_header_class", "also follows the class a request header selects into the module that defines it", True,
    ),
    "AAK-MCP-CODEEXEC-SANDBOX-001": CrossFileRule(
        "mcp_codeexec_sandbox", "also takes the sandbox package's release from any lockfile in the project", True,
    ),
    "AAK-MCP-CODEEXEC-SANDBOX-002": CrossFileRule(
        "mcp_codeexec_sandbox", "also pairs the code that starts a sandbox runtime with the runner it hands code to",
        True,
    ),
    "AAK-SHELL-QUOTED-INTERP-001": CrossFileRule(
        "quoted_shell_interp", "also follows a tool argument into the file from another one", True,
    ),
    "AAK-PQC-KEX-001": CrossFileRule(
        "pq_kex", "also takes the runtime's release from version files anywhere in the project", True,
    ),
    "AAK-PQC-KEX-003": CrossFileRule(
        "pq_kex", "also takes the runtime's release from version files anywhere in the project", True,
    ),
    "AAK-RUNTIME-ADV-004": CrossFileRule(
        "runtime_advisories",
        "also reads uv.toml, pnpm-workspace.yaml and .npmrc in the folders above the file for a setting that "
        "changes its severity",
        True,
    ),
    "AAK-MCP-GATEWAY-DEPLOY-001": CrossFileRule(
        "mcp_gateway_deploy", "also follows a compose service that builds its image into the Dockerfile it builds",
        True,
    ),
}

#: The rules a check does not run.
CROSS_FILE_RULES: frozenset[str] = frozenset(r for r, owner in CROSS_FILE.items() if not owner.partial)

#: The rules a check runs on the file alone, missing a finding that needs another file.
PARTIAL_RULES: frozenset[str] = frozenset(r for r, owner in CROSS_FILE.items() if owner.partial)



def _table_names() -> tuple[frozenset[str], str, tuple[str, str], tuple[tuple[str, ...], ...]]:
    """From `surfaces.CLIENTS`: the directories a plugin manifest sits in, a skill's
    file name, the last two parts of a plugin's hook file, and the trailing parts of
    each other file a plugin keeps at a fixed place below its root (its language
    servers, its monitors), so no client path is spelt here."""
    from agent_audit_kit import surfaces

    project = list(surfaces.rows(scope="project"))
    plugin_dirs = frozenset(
        s.pattern.split("/")[0] for s in project if s.dialect == "plugin-manifest" and "/" in s.pattern
    )
    skill = next(s.pattern.rsplit("/", 1)[-1] for s in project if s.dialect == "skill" and s.pattern.startswith("**/"))
    hooks = next(s.pattern for s in project if s.dialect == "claude-plugin-hooks").split("/")[-2:]
    components = tuple(
        tuple(s.pattern.split("/")[1:]) for s in project
        if s.dialect in ("claude-plugin-lsp", "claude-plugin-monitors") and s.pattern.startswith("**/")
    )
    return plugin_dirs, skill, (hooks[0], hooks[1]), components


def _plugin_manifest_names() -> tuple[str, ...]:
    """The file names of the plugin, extension and marketplace manifests the table lists."""
    from agent_audit_kit import surfaces

    return tuple(sorted({
        s.pattern.rsplit("/", 1)[-1] for s in surfaces.rows(scope="project")
        if s.dialect in ("plugin-manifest", "gemini-extension", "marketplace") and "*" not in s.pattern.rsplit("/", 1)[-1]
    }))


_PLUGIN_DIRS, _SKILL_FILE, _PLUGIN_HOOKS, _PLUGIN_COMPONENTS = _table_names()
_PLUGIN_MANIFEST_NAMES = _plugin_manifest_names()


class FileCheckError(ValueError):
    """A file `check_file` will not check: missing, not a regular file, a symlink,
    over its cap, or outside the project root. `aak check-file` exits 2."""


@dataclass
class FileCheck:
    """The outcome of checking one file.

    Attributes:
        path: The path as given.
        root: The project root the path was judged under (the user's home for a
            user file).
        kind: Its `filekinds` kind.
        checked: Whether a rule of its kind reads the file where it is. False for
            `other`, a user file with no project twin, an ignored path, and a
            recognised file no rule reads yet (`reason` says which).
        reason: Why it was not checked, or what of it is not read; "" otherwise.
        scanners: The scanner modules that ran, sorted.
        context: The files copied beside it, relative to the root, sorted.
        result: The scan of the shadow root, narrowed to the findings on this file
            and every incomplete-run finding. Its paths are relative to `root`.
        rel: The path below the root the scanners saw (a user file's project twin).
        client: The client whose row named the path, if any.
        cross_file_rules: The rules in `CROSS_FILE` the selected scanners own, which
            were not run, sorted.
        line_cache: The checked content's lines, for the report writers, read
            while the shadow root existed.
        read_by: The scanner modules that reported reading the file or a finding
            on it, sorted.
        partial_rules: The rules in `PARTIAL_RULES` the selected scanners own: run
            on the file alone, so a finding that needs another file is missed.
    """

    path: str
    root: Path
    kind: str
    checked: bool
    reason: str
    scanners: tuple[str, ...]
    context: tuple[str, ...]
    result: ScanResult
    rel: str = ""
    client: str | None = None
    cross_file_rules: tuple[str, ...] = ()
    line_cache: object | None = field(default=None, repr=False)
    read_by: tuple[str, ...] = ()
    partial_rules: tuple[str, ...] = ()


# ---- The project root -----------------------------------------------------------------


def _ancestors(start: Path, stop: Path | None) -> Iterator[Path]:
    """`start` and each directory above it, up to and including `stop` when it is
    one of them, else to the file-system root."""
    current = start
    while True:
        yield current
        if stop is not None and current == stop:
            return
        parent = current.parent
        if parent == current:
            return
        current = parent


def find_project_root(path: Path, *, stop: Path | None = None) -> Path:
    """The project root a file belongs to, found by walking up from its directory.

    1. The nearest directory holding `.agent-audit-kit.yml`, unless there are more
       above it: then the highest of them at or below the nearest `.git` (with no
       `.git`, the highest below `stop`), since the lower ones are nested configs
       of that root (`config_tree`), as `aak scan` of it reads them.
    2. Else the nearest holding `.git` (a directory, or the file a worktree has).
    3. Else the nearest one the file sits at a client path below
       (`/x/y/.claude/settings.json` gives `/x/y`): `filekinds.roots_the_path`.
    4. Else the file's own directory.

    The walk stops at `stop`, by default the user's home for a file inside it,
    else the file-system root.

    Args:
        path: The file, which need not exist (content checked under its name).
        stop: The highest directory looked at.
    """
    target = Path(os.path.abspath(path))
    start = target.parent
    if stop is None:
        home = Path.home()
        try:
            start.relative_to(home)
            stop = home
        except ValueError:
            stop = None
    candidates = list(_ancestors(start, stop))
    configs = [d for d in candidates if (d / ".agent-audit-kit.yml").exists()]
    git = next((d for d in candidates if (d / ".git").exists()), None)
    if configs:
        if git is None:
            above = [d for d in configs if d != stop] or configs
            return above[-1]
        inside = [d for d in configs if d == git or git in d.parents]
        return inside[-1] if inside else configs[0]
    if git is not None:
        return git
    for directory in candidates:
        rel = target.relative_to(directory).as_posix()
        if "/" in rel and filekinds.roots_the_path(rel):
            return directory
    return start


# ---- Reading and copying ------------------------------------------------------------------


def _read_target(path: Path) -> bytes:
    """The bytes of the file to check, refusing what no check copies."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise FileCheckError(f"{path}: {exc.strerror or exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise FileCheckError(f"{path} is a symbolic link; check the file it points to")
    if not stat.S_ISREG(st.st_mode):
        raise FileCheckError(f"{path} is not a regular file")
    if st.st_size > FILE_MAX_BYTES:
        raise FileCheckError(f"{path} is larger than {FILE_MAX_BYTES:,} bytes")
    from agent_audit_kit.scanners._helpers import read_bytes_capped

    try:
        return read_bytes_capped(path, FILE_MAX_BYTES)
    except OSError as exc:
        raise FileCheckError(f"{path}: {exc.strerror or exc}") from exc


def _regular(path: Path, max_bytes: int = FILE_MAX_BYTES) -> int | None:
    """A context file's size, when it is a regular file (no symlink) within `max_bytes`."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        return None
    return st.st_size


def _write(shadow: Path, rel: str, data: bytes) -> None:
    dest = shadow.joinpath(*rel.split("/"))
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)


_COPY_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)


def _copy(shadow: Path, rel: str, source: Path) -> None:
    """Copy one context file, opened without following a link; one that went away
    or is no longer a regular file is left out."""
    try:
        fd = os.open(source, _COPY_FLAGS)
    except OSError:
        return
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return
        dest = shadow.joinpath(*rel.split("/"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "wb") as out:
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                out.write(chunk)
    except OSError:
        return
    finally:
        os.close(fd)


def _bundle_dir(root: Path, rel: str, kind: str) -> str | None:
    """The directory whose files a skill or plugin file is judged with, relative to
    the root ("" for the root itself), or None for any other file.

    A skill's own directory; the nearest directory above any other file, up to
    `BUNDLE_MAX_DEPTH` levels, that holds a `SKILL.md` (a skill's manifests and
    scripts are judged with it); a plugin's root for its manifest, hook file,
    language servers or monitors (`hook_injection` reads those only at a plugin's root).
    """
    parts = rel.split("/")
    if kind == "skill":
        return "/".join(parts[:-1])
    if kind == "hooks":
        for tail in _PLUGIN_COMPONENTS:
            if tuple(parts[-len(tail):]) == tail:
                return "/".join(parts[:-len(tail)])
    if kind in ("plugin-manifest", "hooks", "marketplace") and len(parts) >= 2:
        if parts[-2] in _PLUGIN_DIRS or (kind == "hooks" and (parts[-2], parts[-1]) == _PLUGIN_HOOKS):
            return "/".join(parts[:-2])
    for up in range(1, min(BUNDLE_MAX_DEPTH, len(parts)) + 1):
        folder = "/".join(parts[:-up])
        if _regular(root.joinpath(*folder.split("/"), _SKILL_FILE)) is not None:
            return folder
    return None


def _bundle_files(root: Path, top: str, skip: str) -> Iterator[tuple[str, Path]]:
    """The regular files below `root/top`, in walk order, no deeper than
    `BUNDLE_MAX_DEPTH`, pruned as the scanners prune a walk, within the caps."""
    from agent_audit_kit.scanners._helpers import kept_dirs

    base = root.joinpath(*top.split("/")) if top else root
    if not base.is_dir() or base.is_symlink():
        return
    count, spent = 0, 0
    base_str = os.fspath(base)
    for dirpath, dirnames, filenames in os.walk(base_str):
        depth = 0 if dirpath == base_str else os.path.relpath(dirpath, base_str).count(os.sep) + 1
        dirnames[:] = [] if depth >= BUNDLE_MAX_DEPTH else kept_dirs(dirpath, dirnames, root)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            if rel == skip:
                continue
            if count >= BUNDLE_MAX_FILES:
                return
            size = _regular(path, BUNDLE_MAX_BYTES - spent)
            if size is None:
                continue
            count += 1
            spent += size
            yield rel, path


def _root_files(root: Path, folder: str, kinds: frozenset[str]) -> list[str]:
    """The files directly in `folder` (below `root`, "" for the root itself) that
    `filekinds` gives one of `kinds`, as paths below the root, sorted."""
    prefix = folder + "/" if folder else ""
    try:
        names = sorted(entry.name for entry in os.scandir(root.joinpath(*folder.split("/")) if folder else root))
    except OSError:
        return []
    return [prefix + name for name in names if _classify_under(root, prefix + name).kind in kinds]


def _agent_context_names() -> tuple[str, ...]:
    from agent_audit_kit import surfaces

    settings = (
        s.pattern for s in surfaces.rows(scope="project")
        if s.dialect == "claude-settings" and "*" not in s.pattern
    )
    return tuple(dict.fromkeys((*surfaces.mcp_server_configs(), *settings)))


@contextmanager
def _no_card_fetch() -> Iterator[None]:
    """`mcp_server_card` fetches the card `AAK_FETCH_SERVER_CARD_URL` names on every
    scan. A check judges one file and reports only its findings, so it never fetches."""
    from agent_audit_kit.scanners import mcp_server_card

    token = mcp_server_card.FETCH_ALLOWED.set(False)
    try:
        yield
    finally:
        mcp_server_card.FETCH_ALLOWED.reset(token)


# ---- The check ------------------------------------------------------------------------


@dataclass
class _Target:
    """A file to check, resolved and classified, with its bytes."""

    shown: str
    root: Path
    rel: str
    kind: filekinds.FileKind
    data: bytes
    checked: bool
    reason: str


def _not_checked(shown: str, root: Path, kind: filekinds.FileKind, rel: str, reason: str) -> FileCheck:
    return FileCheck(shown, root, kind.kind, False, reason, (), (), ScanResult(), rel, kind.client)


def _ignored(rel: str, ignore_paths: Iterable[str] | None) -> bool:
    for prefix in ignore_paths or ():
        prefix = prefix.replace("\\", "/").strip("/")
        prefix = prefix[2:] if prefix.startswith("./") else prefix
        if prefix and (rel == prefix or rel.startswith(prefix + "/")):
            return True
    return False


def _judged(kind: filekinds.FileKind) -> tuple[bool, str]:
    """Whether a rule of the file's kind reads it where it is, and what of it no rule reads.

    A client path is judged when a row of `surfaces.CLIENTS` names a reader for it at
    this place below the root (`sub/.claude/settings.json` is recognised, and read by
    nothing); a format no scanner reads as a client file yet (`surfaces.EXTRA_PROJECT_SURFACES`)
    is not; a generic file is when a scanner other than the ones that read every
    file reads its kind.
    """
    if kind.source == "client":
        unread = "; ".join(kind.unread)
        if kind.readers:
            return True, unread
        return False, unread or f"AAK recognises this file as {kind.kind}, but no rule reads it at this path"
    if kind.source == "extra":
        return False, f"AAK recognises this file as {kind.kind}, but no rule reads it as a client file yet"
    if scanner_surfaces.modules_for(kind.kind) - scanner_surfaces.GENERIC_READERS:
        return True, ""
    return False, f"AAK recognises this file as {kind.kind}, but no rule reads it yet"


def _resolve(path: Path, project_root: Path | None) -> tuple[str, Path, str, filekinds.FileKind]:
    """`(display path, root, path below the root, kind)` of the file to check."""
    absolute = Path(os.path.abspath(path))
    if project_root is None:
        home = Path.home()
        located = filekinds.classify_absolute(absolute, home)
        if located is not None:
            twin, kind = located
            return str(path), home, twin, kind
        root = find_project_root(absolute)
    else:
        root = Path(os.path.abspath(project_root))
    try:
        rel = (absolute.parent.resolve() / absolute.name).relative_to(root.resolve()).as_posix()
    except ValueError as exc:
        raise FileCheckError(f"{path} is outside the project root {root}") from exc
    return str(path), root, rel, _classify_under(root, rel)


def kind_of(path: Path | str, *, project_root: Path | None = None) -> filekinds.FileKind:
    """The kind `check_file` judges `path` as, with no file read and no scanner
    loaded: the editor answers a file of kind `other` before the engine imports.

    Raises:
        FileCheckError: `path` is outside `project_root`.
    """
    return _resolve(Path(path), project_root)[3]


def _classify_under(root: Path, rel: str) -> filekinds.FileKind:
    """`filekinds.classify(rel)`, unless the root itself sits inside a client path.

    A root named `.claude`, `.vscode` or a plugin's `hooks` (`aak scan ~/.claude`,
    an editor that roots a file at its own directory) makes `hooks.json` or
    `tasks.json` look like any JSON file; the scanners read such a root by its
    name. The path is then classified with the root's last names in front of it,
    when that names a client file at a client path, and checked where it is.
    """
    kind = filekinds.classify(rel)
    if kind.source == "client":
        return kind
    names = [part for part in Path(os.path.abspath(root)).parts[1:] if part.strip("/\\")]
    for count in range(1, min(MIRROR_DEPTH, len(names)) + 1):
        longer = "/".join([*names[-count:], rel])
        found = filekinds.classify(longer)
        if found.source == "client" and filekinds.roots_the_path(longer):
            return found
    return kind


def _prepare(
    path: Path,
    content: bytes | None,
    project_root: Path | None,
    ignore_paths: list[str] | None,
) -> _Target | FileCheck:
    """The target to check, or the `FileCheck` of a file that is not checked."""
    if content is not None and len(content) > CONTENT_MAX_BYTES:
        raise FileCheckError(f"the content is larger than {CONTENT_MAX_BYTES:,} bytes")
    shown, root, rel, kind = _resolve(path, project_root)
    if kind.scope == "user" and not kind.twin:
        return _not_checked(
            shown, root, kind, rel,
            f"a {kind.client} file in the user's home with no project twin; "
            "`aak scan --include-user-config` judges it",
        )
    if kind.kind == filekinds.OTHER:
        return _not_checked(shown, root, kind, rel, "not a file AAK reads (kind: other)")
    if _ignored(rel, ignore_paths):
        return _not_checked(shown, root, kind, rel, "ignored by ignore-paths")
    data = content if content is not None else _read_target(path)
    checked, reason = _judged(kind)
    return _Target(shown, root, rel, kind, data, checked, reason)


def check_file(
    path: Path | str,
    *,
    content: bytes | None = None,
    project_root: Path | None = None,
    rules: list[str] | None = None,
    exclude_rules: list[str] | None = None,
    ignore_paths: list[str] | None = None,
    max_feed_age_days: int | None = None,
    all_scanners: bool = False,
    suppressions: bool = True,
    inline_suppressions: bool = True,
    org_policy: Any = None,
    adjust_suppressions: Callable[[Any], Any] | None = None,
    drop: Callable[[Any], bool] | None = None,
) -> FileCheck:
    """Check one file with the scanners that read its kind.

    Args:
        path: The file. With `content`, the name the content is checked under; it
            need not exist.
        content: The bytes to check instead of the file's (an unsaved buffer, a
            proposed edit). At most `CONTENT_MAX_BYTES`.
        project_root: The root to judge the path under; found with
            `find_project_root` when None (a file in the user's home with a
            project twin is judged as that twin).
        rules: Only these rule ids.
        exclude_rules: Not these rule ids.
        ignore_paths: Paths below the root to leave unchecked, as `aak scan` takes them.
        max_feed_age_days: As `run_scan`'s.
        all_scanners: Run every registered scanner on the shadow root, not only
            the kind's (for debugging the selection).
        suppressions: Apply what `aak scan` suppresses by default (the root's
            waivers and baseline, `aak-ignore` comments in the checked content).
        inline_suppressions: With `suppressions`, also honour `aak-ignore`
            comments in the checked content. False for content an agent proposes
            (the MCP server's `aak_check_config`), so an edit cannot silence the
            findings on itself; the committed waivers and baseline still apply.
        org_policy: The org policy whose allow and deny lists `org_policy` judges
            the file by (`policy.OrgPolicy`), as `run_scan` takes it.
        adjust_suppressions: Changes the root's suppression settings before they
            apply: the org policy's locked rules and waiver bounds
            (`commands._policy_scan.clamp_suppressions`).
        drop: As `engine.run_scan`'s: the findings a nested config's
            `exclude-rules` and `ignore-paths` leave out (`_policy_scan.drop_filter`).

    Raises:
        FileCheckError: The file is missing, not a regular file, a symbolic link,
            over its cap, or outside `project_root`; `content` is over its cap; or
            the root's suppression config is malformed.
    """
    target = _prepare(Path(path), content, project_root, ignore_paths)
    if isinstance(target, FileCheck):
        return target
    return _check([target], rules=rules, exclude_rules=exclude_rules, ignore_paths=ignore_paths,
                  max_feed_age_days=max_feed_age_days, all_scanners=all_scanners, suppressions=suppressions,
                  inline_suppressions=inline_suppressions, org_policy=org_policy,
                  adjust_suppressions=adjust_suppressions, drop=drop)[0]


def check_files(
    paths: Iterable[Path | str],
    *,
    project_root: Path,
    max_files: int = BUNDLE_MAX_FILES,
    rules: list[str] | None = None,
    exclude_rules: list[str] | None = None,
    ignore_paths: list[str] | None = None,
    max_feed_age_days: int | None = None,
    suppressions: bool = True,
    org_policy: Any = None,
    adjust_suppressions: Callable[[Any], Any] | None = None,
    drop: Callable[[Any], bool] | None = None,
) -> list[FileCheck]:
    """`check_file` on several files under one root, in one shadow root.

    The files and their context files are written to one shadow root and the union
    of their kinds' scanners runs once, so the scanner imports and the run are paid
    once (a session's summary, `aak vet`). Each `FileCheck` holds only the findings
    on its own file. At most `max_files` files are checked; the rest are left out.
    A file that is not checked (`other`, ignored) costs nothing.
    """
    out: list[FileCheck | None] = []
    targets: list[_Target] = []
    for i, path in enumerate(paths):
        if i >= max_files:
            break
        target = _prepare(Path(path), None, project_root, ignore_paths)
        if isinstance(target, FileCheck):
            out.append(target)
        else:
            out.append(None)
            targets.append(target)
    checks = iter(_check(targets, rules=rules, exclude_rules=exclude_rules, ignore_paths=ignore_paths,
                         max_feed_age_days=max_feed_age_days, all_scanners=False,
                         suppressions=suppressions, org_policy=org_policy,
                         adjust_suppressions=adjust_suppressions, drop=drop) if targets else [])
    return [item if item is not None else next(checks) for item in out]


def _context(target: _Target) -> dict[str, Path]:
    """The files written beside the target, by path below the root, with their source."""
    if target.kind.scope == "user":
        return {}
    root, rel, kind = target.root, target.rel, target.kind.kind
    names = list(CONTEXT_FILES)
    if kind in DEPENDENCY_CONTEXT_KINDS:
        # Each directory's own: a reader judges a file by the manifest nearest it.
        folders = rel.split("/")[:-1]
        for depth in range(len(folders) + 1):
            names += _root_files(root, "/".join(folders[:depth]), frozenset({"package-manifest", "lockfile"}))
    if kind in AGENT_CONTEXT_KINDS:
        names += _agent_context_names()
    if kind == "ide-task":
        # `launch.json` chains to the tasks in `tasks.json` beside it.
        names += _root_files(root, rel.rpartition("/")[0], frozenset({"ide-task"}))
    out: dict[str, Path] = {}
    for name in dict.fromkeys(names):
        source = root.joinpath(*name.split("/"))
        if name != rel and _regular(source) is not None:
            out[name] = source
    bundle = _bundle_dir(root, rel, kind)
    if bundle is not None:
        for name, source in _bundle_files(root, bundle, rel):
            out.setdefault(name, source)
    return out


def _modules(target: _Target, context: dict[str, Path]) -> set[str]:
    """The kind's scanners, and those of the bundle files' kinds around it."""
    selected = set(scanner_surfaces.modules_for(target.kind.kind))
    bundle = _bundle_dir(target.root, target.rel, target.kind.kind)
    if bundle is not None:
        prefix = bundle + "/" if bundle else ""
        for name in context:
            if name.startswith(prefix):
                selected |= scanner_surfaces.modules_for(filekinds.classify(name).kind)
    return selected


def _copy_plugin_markers(root: Path, shadow: Path) -> None:
    """A root that is a plugin's `hooks` directory: copy the plugin and extension
    manifests beside it, one level up (`.claude-plugin/plugin.json`, a Codex
    `plugin.json`, `gemini-extension.json`), where `hook_injection` looks to tell a
    plugin's hook file from any `hooks.json`. Nothing else above the root is copied."""
    if root.name != _PLUGIN_HOOKS[0] or shadow.parent == shadow:
        return
    places = [""] + sorted(_PLUGIN_DIRS)
    for folder in places:
        source_dir = root.parent / folder if folder else root.parent
        if not source_dir.is_dir() or source_dir.is_symlink():
            continue
        for name in _PLUGIN_MANIFEST_NAMES:
            if _regular(source_dir / name) is not None:
                _copy(shadow.parent, f"{folder}/{name}" if folder else name, source_dir / name)


def _mirror(base: Path, root: Path) -> Path:
    """The shadow root inside `base`: the last `MIRROR_DEPTH` names of `root`'s path."""
    parts = Path(os.path.abspath(root)).parts
    names = [part for part in parts[1:] if part.strip("/\\")][-MIRROR_DEPTH:]
    shadow = base.joinpath(*names) if names else base
    shadow.mkdir(parents=True, exist_ok=True)
    return shadow


def _check(
    targets: list[_Target],
    *,
    rules: list[str] | None,
    exclude_rules: list[str] | None,
    ignore_paths: list[str] | None,
    max_feed_age_days: int | None,
    all_scanners: bool,
    suppressions: bool,
    inline_suppressions: bool = True,
    org_policy: Any = None,
    adjust_suppressions: Callable[[Any], Any] | None = None,
    drop: Callable[[Any], bool] | None = None,
) -> list[FileCheck]:
    from agent_audit_kit import engine
    from agent_audit_kit.sarif.fingerprints import LineCache

    base = Path(tempfile.mkdtemp(prefix="aak-check-"))
    shadow = _mirror(base, targets[0].root)
    try:
        contexts = [_context(t) for t in targets]
        selected: set[str] = set()
        for target, context in zip(targets, contexts):
            selected |= _modules(target, context)
            for name, source in context.items():
                _copy(shadow, name, source)
        for target in targets:
            _write(shadow, target.rel, target.data)
        _copy_plugin_markers(targets[0].root, shadow)
        ran = tuple(sorted(engine.registered_modules() if all_scanners else selected))
        skipped = tuple(sorted(r for r in CROSS_FILE_RULES if CROSS_FILE[r].module in ran))
        partial = tuple(sorted(r for r in PARTIAL_RULES if CROSS_FILE[r].module in ran))
        files_read: dict[str, set[str]] = {}
        with _no_card_fetch():
            result = engine._scan(
                shadow,
                ignore_paths=ignore_paths,
                rules=rules,
                exclude_rules=sorted(set(exclude_rules or ()) | set(skipped)),
                max_feed_age_days=max_feed_age_days,
                only_modules=None if all_scanners else frozenset(selected),
                files_read=files_read,
                org_policy=org_policy,
                drop=drop,
            )
        cache = LineCache(shadow)
        checks: list[FileCheck] = []
        for target, context in zip(targets, contexts):
            read_by = tuple(sorted(m for m, files in files_read.items() if target.rel in files))
            checks.append(_one(
                target, context, result, read_by, ran, (skipped, partial), rules, cache, shadow, suppressions,
                inline_suppressions, adjust_suppressions,
            ))
        return checks
    finally:
        shutil.rmtree(base, ignore_errors=True)


def _one(
    target: _Target,
    context: dict[str, Path],
    scan: ScanResult,
    read_by: tuple[str, ...],
    ran: tuple[str, ...],
    cross: tuple[tuple[str, ...], tuple[str, ...]],
    rules: list[str] | None,
    cache: object,
    shadow: Path,
    suppressions: bool,
    inline_suppressions: bool = True,
    adjust_suppressions: Callable[[Any], Any] | None = None,
) -> FileCheck:
    """One target's `FileCheck`, from the scan of the shadow root its files share."""
    rel = target.rel
    findings = [
        f for f in scan.findings
        if f.file_path == rel or (f.rule_id == SCANNER_FAIL_RULE_ID and f.file_path not in context)
    ]
    was_read = bool(read_by) or any(f.file_path == rel for f in findings)
    result = ScanResult(
        findings=findings,
        files_scanned=1 if was_read else 0,
        rules_evaluated=scan.rules_evaluated,
        scan_duration_ms=scan.scan_duration_ms,
        data_feeds=scan.data_feeds,
        agent_surface_files=1 if was_read and target.checked and target.kind.agent_surface else 0,
        analysis=scan.analysis,
    )
    cache.line(rel, 1)  # type: ignore[attr-defined]
    if suppressions and target.kind.scope == "project":
        _suppress(result, target.root, shadow, cache, inline_suppressions, adjust_suppressions)
    if target.kind.scope == "user":
        shown = Path(os.path.abspath(target.shown)).as_posix()
        for finding in result.findings:
            if finding.file_path == rel:
                finding.file_path = shown
    not_run = tuple(r for r in cross[0] if not rules or r in rules)
    partial = tuple(r for r in cross[1] if not rules or r in rules)
    return FileCheck(
        target.shown, target.root, target.kind.kind, target.checked, target.reason, ran,
        tuple(sorted(context)), result, rel, target.kind.client, not_run, cache, read_by, partial,
    )


def _suppress(
    result: ScanResult, root: Path, shadow: Path, cache: object, inline: bool = True,
    adjust: Callable[[Any], Any] | None = None,
) -> None:
    """What `aak scan` suppresses by default: the real root's waivers and baseline,
    and, unless `inline` is False, `aak-ignore` comments in the checked content (read
    from the shadow copy)."""
    from agent_audit_kit.commands._common import _load_config
    from agent_audit_kit.suppression import apply_suppressions, load_suppression_settings

    try:
        config = _load_config(None, root)
        baseline = config.get("baseline")
        if baseline is not None and not isinstance(baseline, str):
            raise ValueError("baseline in .agent-audit-kit.yml must be a path")
        settings = load_suppression_settings(config, root, baseline_path=baseline, baseline_from_config=True)
    except ValueError as exc:
        raise FileCheckError(str(exc)) from exc
    if adjust is not None:
        settings = adjust(settings)
    if not inline:
        # After `adjust`, so a nested config's `inline-suppressions` cannot turn them back on.
        settings = dataclasses.replace(settings, inline=False, inline_scopes=())
    apply_suppressions(result, shadow, settings, line_cache=cache, narrowed=True)  # type: ignore[arg-type]
