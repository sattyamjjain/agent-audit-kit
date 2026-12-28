from __future__ import annotations

import dataclasses
import os
import subprocess
from collections.abc import Collection, Sequence
from pathlib import Path

from agent_audit_kit._safe_git import safe_git_argv, safe_git_env
from agent_audit_kit.models import Finding, ScanResult

_GIT_TIMEOUT_SECONDS = 30

# Findings about the run itself rather than about a file. The scanner-failure
# finding is filed against the pseudo-path "<scanner>", which is never in a git
# diff, so a path filter drops it -- and `ScanResult.scanner_failures` is derived
# from the findings, so `scan --diff` then exited 0 on a run in which a scanner
# had crashed, which is exactly what #743 exists to prevent.
_INTERNAL_RULE_PREFIX = "AAK-INTERNAL-"


def _git_paths(args: list[str], cwd: Path) -> set[str] | None:
    """Run a NUL-delimited git listing; ``None`` when git cannot answer.

    ``-z`` output is used so a path git would otherwise quote (non-ASCII, a
    double quote, a control character) comes back exactly as the scanners
    record it rather than as a C-style escaped string that matches nothing.

    The scanned repository chooses no program for git to run: its
    ``core.fsmonitor`` command, hooks, filter drivers, external diff and
    textconv are all turned off (``_safe_git``). A planted fsmonitor or clean filter
    ran under ``aak scan --diff`` before.
    """
    try:
        proc = subprocess.run(
            safe_git_argv(cwd, *args),
            cwd=str(cwd),
            env=safe_git_env(),
            capture_output=True,
            text=True,
            timeout=_GIT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return {name for name in proc.stdout.split("\0") if name}


def _changed_paths(project_root: Path, base_ref: str) -> set[str] | None:
    """Paths changed since ``base_ref``, relative to ``project_root``.

    ``None`` means git could not answer (not a repository, an unknown ref, git
    missing, a timeout). An empty set means it answered and nothing under
    ``project_root`` changed. The two used to be the same value, which made a
    clean tree report every finding.
    """
    # --relative: paths come back relative to cwd (the scanned directory, which
    # is how findings record them) and changes outside it are left out. Without
    # it git prints repo-root paths, so scanning a subdirectory matched nothing
    # and dropped every finding. --end-of-options keeps a ref that starts with
    # "-" from being read as an option; "--" keeps it from being read as a path.
    changed = _git_paths(
        ["diff", "--name-only", "--relative", "--no-color", "-z",
         "--end-of-options", base_ref, "--"],
        project_root,
    )
    if changed is None:
        return None
    # A new file nobody has run `git add` on yet is a change too, but it is in
    # no diff. --exclude-standard leaves gitignored files out.
    untracked = _git_paths(["ls-files", "-z", "--others", "--exclude-standard"], project_root)
    return changed | (untracked or set())


class NotShown:
    """What `base_texts` gives for a file git could not show as text."""


def base_texts(project_root: Path, base_ref: str, names: Sequence[str]) -> dict[str, str | NotShown | None]:
    """Each file's text on the side `git diff base_ref` starts from.

    `git diff --raw` names the old blob, so a range (`main...HEAD`) means here what it
    means to `--diff`, and `git cat-file` prints it: neither runs a filter or textconv.

    Args:
        project_root: The scanned directory.
        base_ref: `--diff`'s ref.
        names: Paths relative to `project_root`.

    Returns:
        For each name its text, None when it was not there, or a `NotShown` when git
        could not answer, or the file is a link, not UTF-8 or over `CONFIG_MAX_BYTES`.
    """
    if not names:
        return {}
    listed = _git_output(
        ["diff", "--raw", "--no-abbrev", "--no-renames", "--relative", "--no-color", "-z",
         "--end-of-options", base_ref, "--", *(f":(literal){name}" for name in names)],
        project_root,
    )
    if listed is None:
        return {name: NotShown() for name in names}
    # `:<old mode> <new mode> <old blob> <new blob> <status>`, then the path, each NUL-ended.
    fields = os.fsdecode(listed).split("\0")
    entries = {name: entry.lstrip(":").split(" ") for entry, name in zip(fields[::2], fields[1::2])}
    return {name: _blob_text(project_root, entries.get(name)) for name in names}


def _blob_text(project_root: Path, entry: list[str] | None) -> str | NotShown | None:
    if entry is None:
        return None  # untracked, so in no diff
    mode, blob = entry[0], entry[2]
    if not int(mode, 8):
        return None
    if not mode.startswith("100"):
        return NotShown()
    from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES

    size = _git_output(["cat-file", "-s", blob], project_root)
    if size is None or int(size) > CONFIG_MAX_BYTES:
        return NotShown()
    data = _git_output(["cat-file", "blob", blob], project_root)
    try:
        return NotShown() if data is None else data.decode("utf-8")
    except UnicodeDecodeError:
        return NotShown()


def _git_output(args: list[str], cwd: Path) -> bytes | None:
    """A read-only git command's output, as `_git_paths` runs one; None when it fails."""
    try:
        proc = subprocess.run(safe_git_argv(cwd, *args), cwd=str(cwd), env=safe_git_env(),
                              capture_output=True, timeout=_GIT_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def get_changed_files(project_root: Path, base_ref: str = "HEAD~1") -> set[str]:
    """Return the paths changed since a git base ref, relative to ``project_root``.

    A path counts as changed when ``git diff`` against ``base_ref`` lists it
    (tracked files, staged or not) or when it is untracked and not gitignored.
    Paths are relative to ``project_root`` even when it is a subdirectory of
    the repository, and changes outside it are not included.

    Returns an empty set when git cannot answer: ``project_root`` is not in a
    repository, ``base_ref`` does not resolve, git is not installed, or it
    takes longer than 30 seconds.

    Args:
        project_root: The scanned directory, the repository root or any
            directory inside it.
        base_ref: Git reference to diff against (default: HEAD~1).

    Returns:
        A set of relative file path strings that have changed.
    """
    return _changed_paths(project_root, base_ref) or set()


def _describes_the_run(finding: Finding) -> bool:
    """True for findings no changed-file filter may drop."""
    return finding.rule_id.startswith(_INTERNAL_RULE_PREFIX) or finding.file_path.startswith("<")


def filter_by_diff(
    scan_result: ScanResult,
    project_root: Path,
    base_ref: str = "HEAD~1",
) -> ScanResult:
    """Filter a ScanResult to the findings in files changed since ``base_ref``.

    Findings about the run rather than a file (``AAK-INTERNAL-*``, or a
    pseudo-path such as ``<scanner>``) are always kept, so a scanner crash
    still ends the run as INCOMPLETE under ``--diff``.

    When git cannot answer (not a repository, an unknown ref, git missing, a
    timeout) the original result is returned unfiltered, as it always has
    been. When git answers that nothing under ``project_root`` changed, every
    file-level finding is dropped: a scan of an unchanged directory has
    nothing to report under ``--diff``, which matters in a monorepo whose
    pull request touched a sibling package.

    Args:
        scan_result: The full scan result to filter.
        project_root: The scanned directory, the repository root or any
            directory inside it.
        base_ref: Git reference to diff against (default: HEAD~1).

    Returns:
        A copy of ``scan_result`` (every other field preserved) holding only
        the findings that pass the filter, or ``scan_result`` itself when git
        could not answer.
    """
    changed = _changed_paths(project_root, base_ref)
    return scan_result if changed is None else filter_to_paths(scan_result, changed)


def filter_to_paths(scan_result: ScanResult, changed: Collection[str]) -> ScanResult:
    """`filter_by_diff` for changed paths already listed (`_changed_paths`)."""
    kept = [f for f in scan_result.findings if f.file_path in changed or _describes_the_run(f)]
    return dataclasses.replace(scan_result, findings=kept)
