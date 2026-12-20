"""The checkout a scan read, for SARIF's `versionControlProvenance` (2.1.0, section 3.23).

Read from the checkout's files, never by running git, as `scoring.badge_json`
reads the commit for the badge's provenance: the default `aak scan` starts no
program (tests/test_runs_nothing.py), git reads the repository's `.git/config`,
where some settings make it run a command, and the Action's image has no git.

What is read: the commit HEAD names and its branch (`badge_json.head_commit`),
and the `url` of `[remote "origin"]` in the repository's `config`, with any user
name, password or token, query and fragment dropped. A path or `file:` remote
gives no repository URI, since it would publish a directory name. Git's
`include`, `includeIf` and `insteadOf` are not followed. Whether the working
tree differs from that commit is not read.

Inside GitHub Actions, for a scanned directory inside `GITHUB_WORKSPACE`,
`GITHUB_SHA`, `GITHUB_SERVER_URL` with `GITHUB_REPOSITORY`, and a branch
`GITHUB_REF` fill what the files do not give (a checkout without `.git`, or one
naming no `origin`). They describe `GITHUB_SHA`'s commit, so they are read only
when it is a commit id and the files name no other: not for a directory outside
the workspace, and not for a checkout of another commit.
"""

from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from agent_audit_kit.scoring.badge_json import _COMMIT_RE, _git_dir, _read_small, head_commit

#: `config` is read whole to find one section; a larger one gives no URI.
_CONFIG_MAX_BYTES = 256 * 1024
# The section name is case-insensitive in git, the subsection (`origin`) is not.
_ORIGIN_SECTION_RE = re.compile(r'\s*\[\s*remote\s+"origin"\s*\]\s*(?:[#;].*)?', re.I)
_URL_KEY_RE = re.compile(r"\s*url\s*=\s*(.*?)\s*", re.I)
# `user@host:path`, git's scp-like form. A path after the colon, not `//`.
_SCP_RE = re.compile(r"(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9.-]+):(?!/)([A-Za-z0-9._~/-]+)")
_URL_SCHEMES = frozenset({"https", "http", "ssh", "git"})
_REPOSITORY_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_HEADS = "refs/heads/"


def version_control(project_root: Path) -> dict[str, Any] | None:
    """The `versionControlDetails` object for the checkout holding `project_root`,
    or None when no repository URI can be given (SARIF requires one).

    `mappedTo` (`%SRCROOT%`) is written only when `project_root` is the checkout's
    top, where SARIF's result paths start; a folder inside it is not mapped.
    """
    root = project_root.resolve()
    git_dir = _git_dir(root)
    revision = head_commit(root) if git_dir else None
    branch = _branch(git_dir) if git_dir else None
    uri = _origin_uri(_common_dir(git_dir)) if git_dir else None
    workflow_commit = _commit(os.environ.get("GITHUB_SHA")) if _in_workspace(root) else None
    if workflow_commit and revision in (None, workflow_commit):
        # The variables describe GITHUB_SHA's commit, so they fill only for it: a
        # workflow that checked out another commit gets nothing from them.
        revision = workflow_commit
        uri = uri or _github_uri()
        branch = branch or _env_branch(os.environ.get("GITHUB_REF"))
    if not uri:
        return None
    details: dict[str, Any] = {"repositoryUri": uri}
    if revision:
        details["revisionId"] = revision
    if branch:
        details["branch"] = branch
    if git_dir and _checkout_top(root) == root:
        details["mappedTo"] = {"uriBaseId": "%SRCROOT%"}
    return details


def _common_dir(git_dir: Path) -> Path:
    """Where a linked worktree's `config` and refs live (`commondir`), else `git_dir`."""
    pointer = _read_small(git_dir / "commondir")
    return git_dir / pointer.strip() if pointer and pointer.strip() else git_dir


def _checkout_top(root: Path) -> Path | None:
    return next((d for d in (root, *root.parents) if (d / ".git").is_dir() or (d / ".git").is_file()), None)


def _branch(git_dir: Path) -> str | None:
    head = _read_small(git_dir / "HEAD")
    ref = head.strip()[len("ref:"):].strip() if head and head.strip().startswith("ref:") else ""
    return _env_branch(ref)


def _env_branch(ref: str | None) -> str | None:
    """`main` for `refs/heads/main`; None for a tag, a pull request's merge ref or anything odd."""
    if not ref or not ref.startswith(_HEADS):
        return None
    parts = PurePosixPath(ref[len(_HEADS):]).parts
    if not parts or any(p in ("", ".", "..") for p in parts) or any(c.isspace() or ord(c) < 32 for c in ref):
        return None
    return "/".join(parts)


def _origin_uri(common: Path) -> str | None:
    text = _read_small(common / "config", _CONFIG_MAX_BYTES)
    if text is None:
        return None
    inside = False
    for line in text.splitlines():
        if line.lstrip().startswith("["):
            inside = _ORIGIN_SECTION_RE.fullmatch(line) is not None
            continue
        m = _URL_KEY_RE.fullmatch(line) if inside else None
        if m:
            return clean_uri(m.group(1))
    return None


def clean_uri(raw: str) -> str | None:
    """`raw` as a repository URI with no credentials, query or fragment, or None.

    Only `https`, `http`, `ssh` and `git` URLs and git's scp-like `user@host:path`
    (written `ssh://host/path`) qualify; a path or `file:` URL does not.
    """
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    if not value or any(c.isspace() or ord(c) < 32 for c in value):
        return None
    scp = _SCP_RE.fullmatch(value)
    if scp and "://" not in value:
        return f"ssh://{scp.group(1).lower()}/{scp.group(2)}"
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname
    if parts.scheme.lower() not in _URL_SCHEMES or not host:
        return None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path, "", ""))


def _in_workspace(root: Path) -> bool:
    workspace = os.environ.get("GITHUB_WORKSPACE")
    if not workspace:
        return False
    try:
        top = Path(workspace).resolve()
    except (OSError, RuntimeError):
        return False
    return root == top or top in root.parents


def _commit(value: str | None) -> str | None:
    return value if value and _COMMIT_RE.fullmatch(value) else None


def _github_uri() -> str | None:
    repository = os.environ.get("GITHUB_REPOSITORY") or ""
    if not _REPOSITORY_RE.fullmatch(repository) or ".." in repository:
        return None
    server = (os.environ.get("GITHUB_SERVER_URL") or "https://github.com").rstrip("/")
    return clean_uri(f"{server}/{repository}")


__all__ = ["clean_uri", "version_control"]
