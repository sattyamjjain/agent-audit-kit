from __future__ import annotations

import datetime
import difflib
import io
import json
import os
import stat
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Literal

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.rules.builtin import RULES


@dataclass
class FixAction:
    """Represents an auto-fix action applied (or proposed) for a finding.

    Attributes:
        rule_id: The rule ID that triggered the fix.
        file_path: Path to the file that was fixed.
        description: Human-readable description of the fix.
        applied: Whether the fix was actually applied (False in dry-run).
        writes: Whether the fix changes its file: True once written, or in a dry run
            when it would be; False when the recipe refused the file, could not read
            it or had nothing to change, including the value already set that the
            TRUST-004, TRUST-007 and SECRET-006 recipes report as ``applied``. A dry
            run's ``applied`` is False for a fix it would make and a file it refused
            alike, so `suggest --auto-pr`, which plans from one, counted a refused file
            as a fix.
        safety: ``"safe"`` when the fix cannot change what runs, else ``"unsafe"``:
            the recipe table's label (`autofix.RECIPES`), or the recipe's own for a
            per-change recipe such as a version bump.
        skipped: An unsafe fix left out because `--unsafe-fixes` was not given.
        changes: Each file the fix writes, as (bytes before, bytes after), from the
            dry run `fix_findings` makes of every fix first; `action_diff` renders it.
    """

    rule_id: str
    file_path: str
    description: str
    applied: bool = False
    writes: bool = False
    safety: str = "unsafe"
    skipped: bool = False
    changes: dict[Path, tuple[bytes, bytes]] = field(default_factory=dict, repr=False, compare=False)


@dataclass
class FixPlan:
    """What `fix_findings` did, or in a dry run would do.

    Attributes:
        actions: One `FixAction` per finding a recipe answered and that ran (in a
            dry run, would run), in finding order.
        writes: In a dry run, the content each planned write would leave, by the
            path written (several recipes on one file leave one entry, the last
            content). Empty after a real run. Skipped fixes leave nothing here.
        skipped: The unsafe fixes that would write but were left out, because
            `unsafe_fixes` was off, each with `skipped` set.
    """

    actions: list[FixAction]
    writes: dict[Path, bytes] = field(default_factory=dict)
    skipped: list[FixAction] = field(default_factory=list)


def fix_findings(
    project_root: Path,
    findings: Iterable[Finding],
    *,
    dry_run: bool,
    rule_ids: Iterable[str] | None = None,
    files: Iterable[str] | None = None,
    cve_only: bool = False,
    unsafe_fixes: bool = False,
    include_user_config: bool = False,
) -> FixPlan:
    """Run the recipes of `findings` (one scan's, or one file check's).

    The one loop behind `run_fixes`, `run_cve_fixes`, `aak fix` and the MCP
    server's fix tools: a finding is fixed when its rule is `auto_fixable` (with
    `cve_only`, when it is in the `--cve` subset), its id is in `rule_ids` and its
    file in `files` (POSIX paths below the root), each when given. A real run
    writes the fix log as `run_fixes` always has.

    Every fix is first planned on its own (`_probe`), which says what it would
    write and how safe it is. A safe fix, or any fix with `unsafe_fixes`, then
    runs (in a dry run, its plan is kept for the later recipes' reads); an unsafe
    fix that would write goes to `FixPlan.skipped` instead, and an unsafe one that
    would not (a refusal, nothing found) is dropped, as a recipe that did not run.

    Args:
        project_root: The project the findings' paths are relative to.
        findings: The findings to fix.
        dry_run: Plan only: nothing is written, and `FixPlan.writes` holds what
            each write would leave.
        rule_ids: Only these rules' recipes.
        files: Only findings on these files.
        cve_only: Only the `--cve` subset (`_CVE_FIXABLE_RULES`).
        unsafe_fixes: Also apply the fixes that can change what runs.
        include_user_config: Let a recipe read this machine's launcher caches.

    Returns:
        The actions, the skipped unsafe fixes and, in a dry run, the planned writes.
    """
    fixable = _CVE_FIXABLE_RULES if cve_only else {rid for rid, rule in RULES.items() if rule.auto_fixable}
    wanted_rules = None if rule_ids is None else set(rule_ids)
    wanted_files = None if files is None else {name.replace("\\", "/") for name in files}
    fixes: list[FixAction] = []
    skipped: list[FixAction] = []
    with _planning():
        for finding in findings:
            if finding.rule_id not in fixable:
                continue
            if wanted_rules is not None and finding.rule_id not in wanted_rules:
                continue
            if wanted_files is not None and finding.file_path.replace("\\", "/") not in wanted_files:
                continue
            planned, changes = _probe(project_root, finding, include_user_config)
            if planned is None:
                continue
            planned.changes = changes
            if planned.safety != "safe" and not unsafe_fixes:
                if planned.writes:
                    planned.skipped = True
                    skipped.append(planned)
                continue
            if dry_run:
                _PLANNED.get().update({path: after for path, (_before, after) in changes.items()})  # type: ignore[union-attr]
                fixes.append(planned)
                continue
            fix = _apply_fix(project_root, finding.rule_id, finding.file_path, False,
                             finding=finding, include_user_config=include_user_config)
            if fix:
                fix.safety, fix.changes = planned.safety, changes
                fixes.append(fix)
        writes = dict(_PLANNED.get() or {})

    if not dry_run and fixes:
        _log_fixes(project_root, fixes)
    return FixPlan(fixes, writes if dry_run else {}, skipped)


def _probe(
    project_root: Path, finding: Finding, include_user_config: bool
) -> tuple[FixAction | None, dict[Path, tuple[bytes, bytes]]]:
    """The fix `finding`'s recipe would make, planned against what the run has
    planned so far, and each file it would change as (before, after). The plan is
    thrown away; nothing is written or kept for later reads."""
    outer = _PLANNED.get()
    token = _PLANNED.set(dict(outer or {}))
    try:
        action = _apply_fix(project_root, finding.rule_id, finding.file_path, True,
                            finding=finding, include_user_config=include_user_config)
        planned = dict(_PLANNED.get() or {})
    finally:
        _PLANNED.reset(token)
    changes: dict[Path, tuple[bytes, bytes]] = {}
    for path, after in planned.items():
        if (outer or {}).get(path) == after:
            continue
        try:
            before = _read_bytes(path)
        except OSError:
            before = b""
        if before != after:
            changes[path] = (before, after)
    return action, changes


def action_diff(project_root: Path, action: FixAction, *, max_bytes: int | None = None) -> str:
    """The unified diff of the files one fix writes (its `changes`), credential values
    masked, cut at `max_bytes` per file as `planned_diffs` cuts it."""
    if max_bytes is None:
        max_bytes = DIFF_MAX_BYTES
    out = []
    for path in sorted(action.changes, key=lambda p: p.as_posix()):
        before, after = action.changes[path]
        name = _name_in_project(path, project_root)
        out.append(_diff_text(before, after, name, max_bytes))
    return "".join(out)


def run_fixes(
    project_root: Path,
    dry_run: bool = False,
    *,
    rule_ids: Iterable[str] | None = None,
    files: Iterable[str] | None = None,
    unsafe_fixes: bool = False,
) -> list[FixAction]:
    """Run auto-fixes for all fixable findings in a project.

    Performs a scan, identifies findings for rules marked as
    ``auto_fixable``, and applies the corresponding fix logic: the safe fixes,
    and the unsafe ones too with ``unsafe_fixes``.
    When fixes are actually applied (not dry-run), a log file is
    written to ``.agent-audit-kit/fix-log.json``, or the reason it was
    not is printed on stderr; the fixes stand either way.

    Args:
        project_root: The project root directory to scan and fix.
        dry_run: If True, report what would be fixed without modifying
            any files.
        rule_ids: Only these rules' recipes (`aak fix --rule`).
        files: Only findings on these files, POSIX paths below the root
            (`aak fix --file`).
        unsafe_fixes: Also apply the fixes that can change what runs
            (`--unsafe-fixes`).

    Returns:
        A list of FixAction objects describing what was (or would be)
        fixed; the skipped unsafe fixes are not in it.
    """
    result = run_scan(project_root=project_root)
    return fix_findings(
        project_root, result.findings, dry_run=dry_run, rule_ids=rule_ids, files=files, unsafe_fixes=unsafe_fixes,
    ).actions


#: The longest unified diff `planned_diffs` returns for one file, in bytes of UTF-8;
#: a longer one is cut at a line end and ends with `DIFF_CUT_NOTE`.
DIFF_MAX_BYTES = 20_000
DIFF_CUT_NOTE = "... (diff cut at {limit:,} bytes)"


def _diff_text(before: bytes, after: bytes, name: str, max_bytes: int | None) -> str:
    old = before.decode("utf-8", "replace").splitlines(keepends=True)
    new = after.decode("utf-8", "replace").splitlines(keepends=True)
    lines = []
    for line in difflib.unified_diff(old, new, f"a/{name}", f"b/{name}"):
        # Credential values never leave in a diff (a recipe moves a literal secret
        # into an env reference, so the removed line holds it); the masking is the
        # evidence redaction every report applies.
        lines.append(redact_evidence(line if line.endswith("\n") else line + "\n"))
    text = "".join(lines)
    if max_bytes is not None and len(text.encode("utf-8")) > max_bytes:
        note = DIFF_CUT_NOTE.format(limit=max_bytes)
        budget = max_bytes - len(note.encode("utf-8")) - 1
        kept: list[str] = []
        used = 0
        for line in lines:
            size = len(line.encode("utf-8"))
            if used + size > budget:
                break
            kept.append(line)
            used += size
        text = "".join(kept) + note + "\n"
    return text


def planned_diffs(
    project_root: Path, writes: dict[Path, bytes], *, max_bytes: int | None = DIFF_MAX_BYTES
) -> dict[str, str]:
    """A unified diff per file a dry run would change, keyed by its POSIX path below
    the root (sorted), credential values masked.

    The current bytes are read as the recipes read them (no link followed, only a
    regular file); a file the plan would create diffs against nothing. A write
    that leaves a file as it is gives no diff.
    """
    out: dict[str, str] = {}
    for path in sorted(writes, key=lambda p: p.as_posix()):
        try:
            before = _read_bytes(path)
        except FileNotFoundError:
            before = b""
        except OSError:
            continue
        after = writes[path]
        if before == after:
            continue
        name = _name_in_project(path, project_root)
        out[name] = _diff_text(before, after, name, max_bytes)
    return dict(sorted(out.items()))


def _log_fixes(project_root: Path, fixes: list[FixAction]) -> None:
    """Write the fix log, or say on stderr why it was not written.

    The fixes are already on disk by now, so a refused log is reported rather than
    raised: `aak fix` and `suggest --apply-trivial` still list what they changed.
    """
    refused = _write_fix_log(project_root, fixes)
    if isinstance(refused, _PartlyWritten):
        sys.stderr.write(f"fix: {refused}\n")
    elif refused is not None:
        sys.stderr.write(f"fix: the fix log was not written: {refused}\n")


def _write_fix_log(project_root: Path, fixes: list[FixAction]) -> str | None:
    """Write a JSON log of applied fixes to .agent-audit-kit/fix-log.json.

    The log is the tool's own file, but the scanned repository can ship anything
    under `.agent-audit-kit`: `Path.mkdir(exist_ok=True)` accepted a link to a
    directory outside the project and `Path.write_text` followed a link at the log
    itself, so the log was written wherever either pointed, and a regular file or a
    dangling link in the directory's place raised after every fix had been applied.
    The directory now comes from `_make_dir_inside_project` and the log goes through
    `_write_inside_project`, like every recipe's file.

    Args:
        project_root: The project root directory.
        fixes: List of FixAction objects that were applied.

    Returns:
        None when the log was written, otherwise why it was not.
    """
    log_dir = project_root / ".agent-audit-kit"
    log_data = {
        "timestamp": datetime.datetime.now().isoformat(),
        "fixes_applied": [
            {
                "rule_id": fix.rule_id,
                "file": fix.file_path,
                "description": fix.description,
            }
            for fix in fixes
            if fix.applied
        ],
    }
    refused = _make_dir_inside_project(log_dir, project_root)
    if refused is not None:
        return refused
    log = _as_written(json.dumps(log_data, indent=2) + "\n", "\n")
    return _write_inside_project(log_dir / "fix-log.json", log, project_root)


# ---------------------------------------------------------------------------
# Writing inside the scanned project
#
# `aak fix` writes into the repository it scanned, and that repository decides what sits
# at each path. Through `Path.write_text`, a `.gitignore` linked to a file outside the
# project, such as a shell rc, had the fix's lines appended to that file, a dangling
# link created the file it named, and a FIFO blocked the fix forever, and every other
# recipe wrote its file the same way. Each recipe now asks `_write_refusal` about the
# file it edits before reading it, so it never reads through a link, reads only a
# regular file (`_read_text`, `_read_bytes`), writes through `_write_inside_project`,
# and reports a refusal as "Failed to fix: <reason>", in a dry run too. The fix log and
# `aak pin`'s pin file go into a directory `_make_dir_inside_project` creates or accepts.
# ---------------------------------------------------------------------------


def _is_inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _name_in_project(path: Path, project_root: Path) -> str:
    try:
        return path.relative_to(project_root).as_posix()
    except ValueError:
        return str(path)


def _write_refusal(path: Path, project_root: Path) -> str | None:
    """Why ``path`` must not be written, or None when it may be: it must be a regular
    file or missing, and it and its directory must resolve inside ``project_root``.

    The test reads the path itself (`os.lstat`), so a symlink is refused even when it
    points inside the project, and so is a FIFO, a socket, a device or a directory.
    """
    name = _name_in_project(path, project_root)
    root = project_root.resolve()
    if not _is_inside(path.parent.resolve(), root):
        return f"{name} is in a directory outside the project"
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        info = None
    except OSError as exc:
        return f"{name} could not be examined ({exc.strerror or exc})"
    if info is not None and stat.S_ISLNK(info.st_mode):
        return f"{name} is a symlink"
    if info is not None and not stat.S_ISREG(info.st_mode):
        return f"{name} is not a regular file"
    if not _is_inside(path.resolve(), root):
        return f"{name} resolves outside the project"
    return None


class _PartlyWritten(str):
    """Why `_write_inside_project` did not finish a write it had started: the open had
    already truncated the file, or appended part of the data, so the file may hold part
    of what was meant. Every other reason it returns left the file as it was. Callers
    that say "was not changed" after a reason check for this first; the text says it
    may be partly written, so one that only shows the reason stays honest.
    """


def _write_inside_project(
    path: Path, data: bytes, project_root: Path, mode: Literal["append", "replace"] = "replace"
) -> str | None:
    """Write ``data`` to ``path`` when `_write_refusal` allows it, appended to the file or
    in place of its content. Returns None once written, or why it refused; a refusal or
    an OS error is reported, never raised. An OS error after the open, which in replace
    mode has already emptied the file, comes back as `_PartlyWritten`.

    The file is opened without following a link (O_NOFOLLOW where the OS has one) and
    without waiting (O_NONBLOCK), and its descriptor must still be a regular file before
    a byte is written, so a link or a FIFO put in its place after the check is refused
    too.

    O_NOFOLLOW guards only the last component of the path. A directory above the file
    swapped for a link between the check and the open is followed, and the write lands
    where that link points. The check runs here, right before the open, even when the
    caller asked `_write_refusal` already, so the window is the time between resolving
    the file's directory in that check and opening the file. Winning it takes a local
    attacker changing the tree while `aak fix` or `aak pin` runs; a repository's
    contents alone cannot. Closing it would take opening each directory relative to
    the last without following a link (`os.open` with ``dir_fd`` and O_NOFOLLOW),
    which would also refuse a link that stays inside the project, as this does not.

    Args:
        path: The file to write.
        data: The bytes to write.
        project_root: The scanned project, which the write must stay inside.
        mode: ``"append"`` adds ``data`` at the end; ``"replace"`` truncates first.

    Returns:
        None when written, otherwise the reason it was not.
    """
    refused = _write_refusal(path, project_root)
    if refused is not None:
        return refused
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if mode == "append" else os.O_TRUNC)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o666)
    except OSError as exc:
        return f"{path.name} could not be opened ({exc.strerror or exc})"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return f"{path.name} is not a regular file"
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
    except OSError as exc:
        return _PartlyWritten(
            f"{path.name} could not be written ({exc.strerror or exc}) and may be partly written"
        )
    finally:
        os.close(fd)
    return None


def _replace_inside_project(path: Path, data: bytes, project_root: Path) -> str | None:
    """Make ``data`` the whole content of ``path``, when `_write_refusal` allows it, by
    writing a new file beside it and moving that over it. Returns None once done, or
    why it refused; a refusal or an OS error is reported, never raised, and leaves
    ``path`` as it was, since a write that fails part way fails on the new file, which
    is removed.

    `_write_inside_project` writes in place, and its open empties the file before a
    byte goes in, so a full disk part way through left part of it. For a file the
    user keeps, such as their pre-commit config, that is the wrong failure. The new
    file is created with O_CREAT, O_EXCL and O_NOFOLLOW in ``path``'s directory, so
    nothing already there, a link included, can stand in for it; it takes the
    original's permission bits and is synced before the move; and `_write_refusal`
    is asked about ``path`` again just before `os.replace`, which renames over a
    link rather than writing through it in any case. As a new file it no longer
    shares its contents with another hard link to the old one, and it belongs to
    whoever runs the command.
    """
    refused = _write_refusal(path, project_root)
    if refused is not None:
        return refused
    try:
        mode: int | None = stat.S_IMODE(os.lstat(path).st_mode)
    except FileNotFoundError:
        mode = None
    except OSError as exc:
        return f"{path.name} could not be examined ({exc.strerror or exc})"
    if mode is not None:
        # A rename needs only the directory to be writable, so a file the user made
        # read-only would be replaced all the same; it is opened for writing first,
        # without truncating it, and refused as an in-place write refuses it.
        flags = os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            os.close(os.open(path, flags))
        except OSError as exc:
            return f"{path.name} could not be opened ({exc.strerror or exc})"
    temp = path.with_name(f".{path.name}.aak-{os.getpid()}-{os.urandom(4).hex()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(temp, flags, 0o666)
    except OSError as exc:
        return f"{path.name} could not be written ({exc.strerror or exc})"
    moved = False
    try:
        try:
            if mode is not None and hasattr(os, "fchmod"):
                os.fchmod(fd, mode)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        refused = _write_refusal(path, project_root)
        if refused is not None:
            return refused
        os.replace(temp, path)
        moved = True
    except OSError as exc:
        return f"{path.name} could not be written ({exc.strerror or exc})"
    finally:
        if not moved:
            try:
                os.unlink(temp)
            except OSError:
                pass
    return None


def _make_dir_inside_project(path: Path, project_root: Path) -> str | None:
    """Create the directory ``path`` when nothing is there and its parent resolves inside
    ``project_root``. Returns None when ``path`` is a directory inside the project, or
    why it is not; a refusal or an OS error is reported, never raised.

    `os.mkdir` never follows a link at ``path``, so a dangling one creates nothing and
    is refused, as is a regular file, a FIFO or anything else that is not a directory.
    A link to a directory is followed like any directory above a file `_write_refusal`
    allows: it may lead elsewhere inside the project, never out of it. A link loop
    reads as not a directory before anything resolves it, since `Path.resolve` raises
    on one before Python 3.13.
    """
    name = _name_in_project(path, project_root)
    root = project_root.resolve()
    if not _is_inside(path.parent.resolve(), root):
        return f"{name} is in a directory outside the project"
    try:
        os.mkdir(path)
    except FileExistsError:
        if not path.is_dir():
            return f"{name} is not a directory"
        if not _is_inside(path.resolve(), root):
            return f"{name} resolves outside the project"
    except OSError as exc:
        return f"{name} could not be created ({exc.strerror or exc})"
    return None


_READ_FLAGS = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
)


def _open_regular(path: Path) -> int:
    """A descriptor to read ``path`` from, opened as `_write_inside_project` opens one to
    write: without following a link or waiting on a FIFO, and only when it is a regular
    file. Anything else raises OSError, as a missing file does.

    A recipe asks `_write_refusal` before it reads, which refuses a link, a FIFO or a
    directory by name; this refuses one put in the file's place after that look, so a
    recipe never reads through a link or waits on a FIFO.
    """
    fd = os.open(path, _READ_FLAGS)
    try:
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError:
        os.close(fd)
        raise
    if not regular:
        os.close(fd)
        raise OSError(f"{path.name} is not a regular file")
    return fd


def _read_text(path: Path, encoding: str = "utf-8", newline: str | None = None) -> str:
    """``path``'s text as `Path.read_text` decodes it, with ``encoding`` and universal
    newlines, read through `_open_regular`. The recipes read with `Path.read_text`
    before, and decode the same way still, so a CRLF file comes out with LF line ends
    as it did; ``newline=""`` reads the line ends as they are, for a recipe that edits
    the text in place. In a dry run, a file an earlier recipe would have written is
    read as that write would have left it (see `_planning`).

    UTF-8 unless a caller says otherwise. The JSON recipes passed no encoding, so
    on Windows they decoded a settings file with the ANSI code page: a non-ASCII
    character came back as mojibake and was written back that way, and a byte that
    code page leaves undefined raised UnicodeDecodeError, which no recipe catches."""
    planned = _planned(path)
    if planned is not None:
        return io.TextIOWrapper(io.BytesIO(planned), encoding=encoding, newline=newline).read()
    with open(_open_regular(path), encoding=encoding, newline=newline) as handle:
        return handle.read()


def _read_bytes(path: Path) -> bytes:
    """``path``'s bytes, read through `_open_regular`, or in a dry run as an earlier
    recipe would have written them (see `_planning`)."""
    planned = _planned(path)
    if planned is not None:
        return planned
    with open(_open_regular(path), "rb") as handle:
        return handle.read()


def _as_written(text: str, newline: str = os.linesep) -> bytes:
    """``text`` in UTF-8, each line ending ``newline``.

    `os.linesep`, the default, is what `Path.write_text` wrote, and still what the
    policy `pipelock import` writes and the text report get, as their named `-o`
    twins do. A recipe rewriting a project's file passes the ending the file
    already uses (`_newline_of`): with `os.linesep`, `aak fix` turned an LF
    checkout's config CRLF on Windows, every line a change, and, since the
    recipes read with universal newlines, a CRLF one LF on Linux and macOS. The
    fix log and `aak pin`'s pin file, data AAK reads back itself, pass LF, so a
    team's pin file is the same bytes whichever OS wrote it.
    """
    return (text if newline == "\n" else text.replace("\n", newline)).encode("utf-8")


def _newline_in(raw: bytes) -> str:
    """The line ending a file's bytes use: CRLF when its first line break is one, else
    LF, which a file without a line break gets too. A file mixing the two is rewritten
    with the first one's."""
    end = raw.find(b"\n")
    return "\r\n" if end > 0 and raw[end - 1:end] == b"\r" else "\n"


def _newline_of(path: Path) -> str:
    """`_newline_in` for the file a recipe is about to rewrite, read as the recipes
    read (`_read_bytes`: no link followed, a dry run's planned write first); LF for a
    file that cannot be read, a new one included."""
    try:
        return _newline_in(_read_bytes(path))
    except OSError:
        return "\n"


def _write_json(path: Path, data: object, project_root: Path, dry_run: bool = False) -> str | None:
    """Write ``data`` to ``path`` as the JSON recipes always have, indented by two with
    a final newline, in the line ending the file already uses, through `_write_fix`."""
    text = json.dumps(data, indent=2) + "\n"
    return _write_fix(path, _as_written(text, _newline_of(path)), project_root, dry_run)


# What a dry run's recipes would have written, by path. A real run applies the fixes
# one finding at a time, so a recipe reaching a file an earlier one rewrote reads the
# rewrite: the second ToolNode finding in a file found the codemod applied and made no
# action, while a dry run read the file unchanged and listed the rewrite once per
# finding (#1060). A dry run now records each write here instead of skipping it, and
# the recipes' reads take what it recorded, so it lists what a real run would do.
_PLANNED: ContextVar[dict[Path, bytes] | None] = ContextVar("aak_planned_writes", default=None)


@contextmanager
def _planning() -> Iterator[None]:
    """Record a dry run's writes for its later reads, while the block runs."""
    token = _PLANNED.set({})
    try:
        yield
    finally:
        _PLANNED.reset(token)


def _planned(path: Path) -> bytes | None:
    """What a dry run has planned for ``path`` so far, or None."""
    planned = _PLANNED.get()
    return None if planned is None else planned.get(path)


def _write_fix(
    path: Path, data: bytes, project_root: Path, dry_run: bool, mode: Literal["append", "replace"] = "replace"
) -> str | None:
    """A recipe's write: `_write_inside_project`, or in a dry run the content the write
    would leave, recorded for the run's later reads (see `_planning`). Returns None, or
    why a real write was refused."""
    if not dry_run:
        return _write_inside_project(path, data, project_root, mode=mode)
    planned = _PLANNED.get()
    if planned is None:
        return None
    if mode == "append":
        before = planned.get(path)
        if before is None:
            try:
                before = _read_bytes(path)
            except FileNotFoundError:
                before = b""
            except OSError:
                return None
        data = before + data
    planned[path] = data
    return None


def _apply_fix(
    project_root: Path,
    rule_id: str,
    file_path: str,
    dry_run: bool,
    *,
    finding: Finding | None = None,
    include_user_config: bool = False,
) -> FixAction | None:
    """Run the rule's recipe from the table (`autofix.RECIPES`) on one finding.

    The action carries the recipe's safety: the table's label, or for a
    per-change recipe the one the recipe set on the action. No safety filter runs
    here; `fix_findings` applies it.

    Args:
        project_root: The project root directory.
        rule_id: The rule ID to fix.
        file_path: Relative path to the file containing the finding.
        dry_run: If True, do not modify files.
        finding: The finding, for a recipe that fixes one declaration or server.
        include_user_config: The recipe may read this machine's launcher caches.

    Returns:
        A FixAction if a fix was attempted, or None if not applicable.
    """
    from agent_audit_kit.autofix import PER_CHANGE, RECIPES, FixRequest

    recipe = RECIPES.get(rule_id)
    full_path = project_root / file_path
    if recipe is None or not full_path.is_file():
        return None
    action = recipe.fn(FixRequest(project_root, full_path, rule_id, dry_run, finding, include_user_config))
    if action is not None and recipe.safety != PER_CHANGE:
        action.safety = recipe.safety
    return action


# ---------------------------------------------------------------------------
# CVE auto-remediations (--cve flag)
# ---------------------------------------------------------------------------

_CVE_FIXABLE_RULES: frozenset[str] = frozenset({
    "AAK-LANGCHAIN-001",  # CVE-2026-34070 — bump langchain-core >=1.2.22
    "AAK-LANGCHAIN-003",  # CVE-2025-68664 — bump langchain-core >=0.3.14
    "AAK-LITELLM-CVE-2026-30623-PIN-001",  # CVE-2026-30623 — bump litellm >=1.83.7
})


def run_cve_fixes(project_root: Path, dry_run: bool = True, *, unsafe_fixes: bool = False) -> list[FixAction]:
    """Apply the `--cve` subset of auto-fixes.

    Scope is deliberately narrow: only rules where the remediation is
    mechanical (version bump in a lockfile or manifest). Any rule that
    needs a code change — auth-bypass handlers, SSRF hardening, OAuth
    scope reshuffles — is refused here, because false confidence kills
    scanners (ROADMAP §5).

    Args:
        project_root: project to fix.
        dry_run: if True, report proposed fixes without modifying files.
        unsafe_fixes: also apply the bumps that leave their minor release line.
    """
    result = run_scan(project_root=project_root)
    return fix_findings(
        project_root, result.findings, dry_run=dry_run, cve_only=True, unsafe_fixes=unsafe_fixes,
    ).actions
