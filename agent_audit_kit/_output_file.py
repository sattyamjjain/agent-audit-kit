"""Writing the file a command's `-o` names, when the scanned tree may already hold it.

A report's name is often no secret: `--ci` always writes `agent-audit-results.sarif`,
and a workflow file says what its `-o` is. A repository, or a pull request to one, can
commit a symlink under that name, and `Path.write_text` follows it, so the report
replaced a file outside the checkout. `write_output` writes a path inside the current
directory or the scanned project through `fix._write_inside_project`, which refuses a
link, a FIFO and a directory that leads outside. A path anywhere else (`/tmp/x.json`,
`/dev/stdout`) is the operator's choice alone and is written as given. `project_root` has no default, so a new caller has
to say which project it read.
"""

from __future__ import annotations

import os
from pathlib import Path


class OutputRefused(OSError):
    """The output file was not written; the text says why."""


def _same_dir(one: Path, other: Path) -> bool:
    try:
        return os.path.samefile(one, other)
    except OSError:
        return False


def _guarding_roots(path: Path, project_root: Path | None) -> list[Path]:
    """The current directory and `project_root`, those of them `path` is in.

    Each must allow the write: a project below the current directory may link to a
    directory beside it, which is inside the current directory all the same.

    `path` is in one when a directory above it is that directory: a directory its
    spelling goes through once `..` is folded (`../x` leaves the current directory, as
    its operator meant), or one above where its own directory resolves to. Directories are compared as the file system knows them, not
    by name, so a second spelling of the root (`/tmp` for `/private/tmp`, another letter
    case on macOS) is the root, and a link on the way out does not read as "somewhere
    else". The filesystem root guards nothing: everything, `/dev/stdout` included, is
    inside it.
    """
    folded, real = Path(os.path.abspath(path)), path.parent.resolve()
    above = {*folded.parents, real, *real.parents}
    if folded.parent.resolve() != real:  # a `..` after a link: folding it named another directory
        above.update(path.absolute().parents)
    roots = []
    for root in (Path.cwd(), project_root):
        if root is None:
            continue
        root = root if root.is_dir() else root.parent
        if _same_dir(root, Path(root.absolute().anchor)):
            continue
        if any(_same_dir(folder, root) for folder in above):
            roots.append(root)
    return roots


def check_output(path: Path, project_root: Path | None) -> None:
    """Raise OutputRefused when `write_output` would refuse `path` as it is now."""
    from agent_audit_kit.fix import _write_refusal

    for root in _guarding_roots(path, project_root):
        refused = _write_refusal(path, root)
        if refused is not None:
            raise OutputRefused(refused)


def write_output(path: Path, data: str | bytes, project_root: Path | None) -> None:
    """Write `data` to `path`; text as `Path.write_text` writes it in UTF-8.

    Args:
        path: The file to write.
        data: Its whole content.
        project_root: The scanned project, whose files are as untrusted as the
            current directory's; None for a command that reads no project.

    Raises:
        OutputRefused: `path` is inside the project or the current directory and is a
            link, a FIFO or in a directory that leads outside, or could not be written.
        OSError: `path` is elsewhere and could not be written.
    """
    from agent_audit_kit.fix import _as_written, _write_inside_project

    blob = data if isinstance(data, bytes) else _as_written(data)
    roots = _guarding_roots(path, project_root)
    if not roots:
        path.write_bytes(blob)
        return
    check_output(path, project_root)
    refused = _write_inside_project(path, blob, roots[-1])
    if refused is not None:
        raise OutputRefused(refused)
