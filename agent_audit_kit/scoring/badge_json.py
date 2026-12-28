"""The badge `aak score --badge-json` writes, and the provenance file beside it.

The badge is a shields.io endpoint document (`schemaVersion`, `label`,
`message`, `color`), so a README shows it through
`https://img.shields.io/endpoint?url=<where the file is served>`. The SVG
`aak score --badge` prints is a picture of a grade that nobody can check; this
file is meant to be attested in CI (`actions/attest`) and checked with
`gh attestation verify`, and its provenance file says what produced it: the
AgentAuditKit version, the SHA-256 of the rule bundle that release ships (the
digest `aak export-rules` prints and a release publishes as
`rules.json.sha256`), the commit the checkout was at, the open findings by
severity, how many findings a waiver, an `aak-ignore` comment or a baseline
suppressed, how many advisory-tier findings the grade left out
(`rules/tiers.py`, as `aak scan --score` leaves them out), and when each offline
data feed the scan read was built (a newer
advisory feed can lower the grade of an unchanged project). Both files are
byte-for-byte the same for the same project, commit, release and feeds, except
the provenance's `date`.

docs/guides/secure-your-mcp-server.md shows the workflow and the verification.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from agent_audit_kit._output_file import check_output, write_output
from agent_audit_kit import __version__
from agent_audit_kit.models import ScanResult, Severity

#: The badge's left-hand text.
LABEL = "AAK"

#: `schema` of the provenance document; bumped when a key changes meaning.
PROVENANCE_SCHEMA = "agent-audit-kit/badge-provenance/1"

#: shields.io named colours for each `compute_score` grade.
GRADE_COLORS: dict[str, str] = {
    "A": "brightgreen",
    "B": "green",
    "C": "yellow",
    "D": "orange",
    "F": "red",
}

# A commit id: SHA-1 (40 hex digits) or SHA-256 (64) object format.
_COMMIT_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
# HEAD, a loose ref and a `.git` file are a line each; packed-refs holds one
# line per ref, read once.
_SMALL_FILE_MAX_BYTES = 4096
_PACKED_REFS_MAX_BYTES = 16 * 1024 * 1024


def endpoint_document(grade: str, version: str = __version__) -> dict[str, Any]:
    """The shields.io endpoint document for `grade`, graded by AAK `version`."""
    return {
        "schemaVersion": 1,
        "label": LABEL,
        "message": f"{grade} \N{MIDDLE DOT} {version}",
        "color": GRADE_COLORS.get(grade, "lightgrey"),
    }


def render(doc: dict[str, Any]) -> bytes:
    """A document as written: sorted keys, two-space indent, UTF-8, one trailing newline."""
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def provenance_path(badge_path: Path) -> Path:
    """`badge.json` -> `badge-provenance.json`, in the same directory."""
    return badge_path.with_name(f"{badge_path.stem}-provenance.json")


def provenance_document(
    result: ScanResult, badge: bytes, commit: str | None, now: dt.datetime
) -> dict[str, Any]:
    """What produced `badge`: the release, its rule bundle, the commit, the counts."""
    from agent_audit_kit.bundle import bundle_sha256

    return {
        "schema": PROVENANCE_SCHEMA,
        "aakVersion": __version__,
        "ruleBundleSha256": bundle_sha256(),
        "commit": commit,
        "date": now.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "score": result.score,
        "grade": result.grade,
        "findings": {
            sev.value: sum(1 for f in result.findings if f.severity == sev) for sev in Severity
        },
        "suppressed": len(result.suppressed),
        "advisoryHidden": result.advisory_hidden,
        # The org policy the grade was read under: its name and SHA-256, never its
        # source, which can be a local path, and the file is published.
        "policy": ({"name": result.policy["name"], "sha256": result.policy["sha256"]} if result.policy else None),
        "dataFeeds": {name: _feed_entry(feed) for name, feed in sorted(result.data_feeds.items())},
        "badgeSha256": hashlib.sha256(badge).hexdigest(),
    }


def _feed_entry(feed: dict[str, str]) -> dict[str, str]:
    """When a feed was built and whether it was the bundled or the cached copy.
    Never the feed's error text, which can hold a local path, and the file is
    published."""
    if "error" in feed:
        return {"origin": "unreadable"}
    return {key: feed[key] for key in ("generatedAt", "origin") if key in feed}


def write_badge_files(
    result: ScanResult, project_root: Path, badge_path: Path, now: dt.datetime | None = None
) -> tuple[Path, Path]:
    """Write the badge to `badge_path` and its provenance beside it.

    `result` must already be scored (`compute_score`). The directory is created
    when missing. Raises OSError when a file cannot be written.
    """
    badge = render(endpoint_document(result.grade or "F"))
    provenance = render(
        provenance_document(
            result, badge, head_commit(project_root), now or dt.datetime.now(dt.timezone.utc)
        )
    )
    prov_path = provenance_path(badge_path)
    for target in (badge_path, prov_path):  # before the directory is made, or either file written
        check_output(target, project_root)
    badge_path.parent.mkdir(parents=True, exist_ok=True)
    write_output(badge_path, badge, project_root)
    write_output(prov_path, provenance, project_root)
    return badge_path, prov_path


def head_commit(start: Path) -> str | None:
    """The commit the git checkout holding `start` is at, read from its files.

    No git process runs: git reads the repository's `.git/config`, where some
    settings make it run a command (docs/trust/threat-model.md), and the
    Action's image has no git. HEAD is either a commit id (a detached checkout,
    as `actions/checkout` leaves a pull request) or `ref: refs/...`, looked up
    as a loose ref file and then in `packed-refs`, in the repository's common
    directory for a linked worktree. Anything else, such as a reftable
    repository, a branch with no commit yet or no checkout at all, is None.
    """
    git_dir = _git_dir(start.resolve())
    if git_dir is None:
        return None
    head = _read_small(git_dir / "HEAD")
    if head is None:
        return None
    head = head.strip()
    if _COMMIT_RE.fullmatch(head):
        return head
    if not head.startswith("ref:"):
        return None
    ref = head[len("ref:"):].strip()
    parts = PurePosixPath(ref).parts
    if not parts or parts[0] != "refs" or any(p in ("", ".", "..") for p in parts):
        return None
    common = git_dir
    pointer = _read_small(git_dir / "commondir")
    if pointer is not None and pointer.strip():
        common = git_dir / pointer.strip()
    for base in dict.fromkeys((git_dir, common)):
        loose = _read_small(base / ref)
        if loose is not None and _COMMIT_RE.fullmatch(loose.strip()):
            return loose.strip()
    return _packed_ref(common / "packed-refs", ref)


def _git_dir(start: Path) -> Path | None:
    """The `.git` directory of the checkout holding `start`, following a `.git`
    file (`gitdir: ...`, a linked worktree or a submodule)."""
    for directory in (start, *start.parents):
        dot = directory / ".git"
        if dot.is_dir():
            return dot
        if dot.is_file():
            text = _read_small(dot)
            if text is None or not text.startswith("gitdir:"):
                return None
            target = Path(text[len("gitdir:"):].strip())
            return target if target.is_absolute() else directory / target
    return None


def _packed_ref(packed: Path, ref: str) -> str | None:
    text = _read_small(packed, _PACKED_REFS_MAX_BYTES)
    if text is None:
        return None
    for line in text.splitlines():
        sha, _, name = line.partition(" ")
        if name.strip() == ref and _COMMIT_RE.fullmatch(sha):
            return sha
    return None


def _read_small(path: Path, max_bytes: int = _SMALL_FILE_MAX_BYTES) -> str | None:
    from agent_audit_kit.scanners._helpers import read_text_capped

    try:
        return read_text_capped(path, max_bytes)
    except (OSError, UnicodeDecodeError):
        return None


__all__ = [
    "GRADE_COLORS",
    "LABEL",
    "PROVENANCE_SCHEMA",
    "endpoint_document",
    "head_commit",
    "provenance_document",
    "provenance_path",
    "render",
    "write_badge_files",
]
