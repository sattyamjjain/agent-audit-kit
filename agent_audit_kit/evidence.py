"""Evidence bundles: what one scan produced, packed into one archive an auditor can file.

`aak evidence create` (`commands/evidence.py`) runs one scan with the project's
config and hands every report it already writes elsewhere to this module: the
scan's JSON, SARIF and HTML, the SBOM, AI-BOM and CBOM `aak sbom` writes, the OpenVEX
document `aak vex` writes, the framework reports `aak scan --compliance` prints,
the rule bundle `aak export-rules` writes, the pins `aak verify` compares, and the
feed provenance a scan records, and `output/auditor_index.py`'s index of them by
the five records an auditor asks for. Nothing here writes a report of its own;
this module adds the manifest, the zip and the check.

The archive
-----------
A zip whose members are sorted by name, each a regular file (mode 0644, made on
Unix) compressed with DEFLATE at level 9 and stamped with the bundle's
`createdAt` (clamped to 1980-01-01, the earliest time a zip can hold), with no
directory entries, no extra fields and no comment. `manifest.json`
(`schema/evidence-v1.schema.json`) lists every other member's SHA-256 and size;
with `--sign`, `manifest.json.sigstore.json` is the Sigstore bundle of
`manifest.json`'s bytes, so the signature covers every listed file. `createdAt`
is `SOURCE_DATE_EPOCH` when set, else the current time to the second, so two
bundles of the same tree made with the same `SOURCE_DATE_EPOCH` on the same day
are byte-identical (`docs/evidence.md` lists what would make them differ).

Reading a bundle from somewhere else
------------------------------------
`check_archive` reads the file once, at most `MAX_BUNDLE_BYTES`, and refuses it
before decompressing anything when it holds more than `MAX_MEMBERS` members or
declares more than `MAX_TOTAL_BYTES` uncompressed. Each member is read a mebibyte
at a time and stops at the size the archive declares for it, so one whose header
understates its size never inflates past that size in memory (`_member`). Nothing
is extracted to disk. A member named twice, one the manifest does not list, one it
lists that is missing, and one whose size, CRC or SHA-256 does not match are each a
problem that fails the check.
"""

from __future__ import annotations

import getpass
import hashlib
import io
import json
import os
import platform
import stat
import subprocess
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from agent_audit_kit import __version__
from agent_audit_kit._safe_git import safe_git_argv, safe_git_env

__all__ = [
    "MANIFEST_NAME",
    "PREDICATE_SCHEMA_VERSION",
    "PREDICATE_TYPE",
    "SCHEMA_VERSION",
    "SIGNATURE_NAME",
    "Checked",
    "EvidenceError",
    "check_archive",
    "created_at",
    "git_state",
    "host_identity",
    "manifest_bytes",
    "manifest_for",
    "pack",
    "predicate",
    "readme",
    "stamp",
]

SCHEMA_VERSION = "evidence-v1"
PREDICATE_SCHEMA_VERSION = "evidence-predicate-v1"
#: The in-toto predicate type `--predicate` writes for `actions/attest`. An
#: identifier, not a page: in-toto asks only that it be a URI this project controls.
PREDICATE_TYPE = "https://sattyamjjain.github.io/agent-audit-kit/attestations/scan-result/v1"
MANIFEST_NAME = "manifest.json"
SIGNATURE_NAME = "manifest.json.sigstore.json"

#: What `check_archive` reads: the file, the members, their declared total, the manifest.
MAX_BUNDLE_BYTES = 512_000_000
MAX_MEMBERS = 2_000
MAX_TOTAL_BYTES = 1_000_000_000
MAX_MANIFEST_BYTES = 8_000_000
_READ_STEP = 1 << 20

_ZIP_EARLIEST = (1980, 1, 1, 0, 0, 0)
_GIT_TIMEOUT_SECONDS = 30
_HEX64 = frozenset("0123456789abcdef")


class EvidenceError(ValueError):
    """A file `check_archive` cannot read as an evidence bundle; the message says why."""


def stamp(moment: datetime) -> str:
    """`moment` as the manifest writes times: RFC 3339, UTC, whole seconds."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def created_at() -> datetime:
    """The bundle's `createdAt`: `SOURCE_DATE_EPOCH` when set, else now, to the second.

    Raises:
        ValueError: `SOURCE_DATE_EPOCH` is set but is not a whole number of seconds
            (reproducible-builds.org asks a build that cannot honour it to stop).
    """
    from agent_audit_kit.output.cbom import source_date

    pinned = source_date(os.environ.get("SOURCE_DATE_EPOCH"))
    if pinned is None:
        return datetime.now(timezone.utc).replace(microsecond=0)
    return datetime.strptime(pinned, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def manifest_for(facts: Mapping[str, Any], members: Mapping[str, bytes], created: datetime) -> dict[str, Any]:
    """The manifest: the fixed header, `facts`, and `{path, sha256, bytes}` for every member, by path."""
    doc: dict[str, Any] = {
        "schemaVersion": SCHEMA_VERSION,
        "tool": "AgentAuditKit",
        "aakVersion": __version__,
        "createdAt": stamp(created),
    }
    doc.update(facts)
    doc["files"] = [{"path": name, "sha256": _sha256(members[name]), "bytes": len(members[name])}
                    for name in sorted(members)]
    return doc


def manifest_bytes(manifest: Mapping[str, Any]) -> bytes:
    """`manifest.json`'s bytes: sorted keys, two-space indent, one final newline."""
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _zip_time(moment: datetime) -> tuple[int, int, int, int, int, int]:
    utc = moment.astimezone(timezone.utc)
    fields = (utc.year, utc.month, utc.day, utc.hour, utc.minute, utc.second)
    return max(fields, _ZIP_EARLIEST)


def pack(members: Mapping[str, bytes], created: datetime) -> bytes:
    """The zip the module docstring describes, holding `members` (manifest included)."""
    when = _zip_time(created)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in sorted(members):
            info = zipfile.ZipInfo(name, date_time=when)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix, so external_attr reads as a mode on every OS
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(info, members[name], compresslevel=9)
    return buffer.getvalue()


def predicate(manifest: Mapping[str, Any], manifest_blob: bytes) -> dict[str, Any]:
    """The in-toto predicate `--predicate` writes: what the manifest says about the
    scan, and the manifest's own SHA-256, for a policy that reads the attestation
    without opening the archive it names as its subject."""
    return {
        "schemaVersion": PREDICATE_SCHEMA_VERSION,
        "tool": manifest["tool"],
        "aakVersion": manifest["aakVersion"],
        "createdAt": manifest["createdAt"],
        "project": manifest["project"],
        "scan": manifest["scan"],
        "ruleBundleSha256": manifest["ruleBundle"]["sha256"],
        "manifestSha256": _sha256(manifest_blob),
    }


def readme(created: datetime) -> str:
    """README.txt: what the archive holds and how to check it, for a reader without AAK's docs."""
    return f"""AgentAuditKit evidence bundle
=============================

Written by AgentAuditKit {__version__} (aak evidence create) at {stamp(created)}.

manifest.json lists every other file with its SHA-256 and size, and records the
project, its git commit, the scan's totals, the rule bundle's SHA-256 and the
offline feeds the scan read. Check the archive against it with:

    aak evidence verify <this file>

and, when manifest.json.sigstore.json is present, who signed it with:

    aak evidence verify <this file> --signature --signer-identity ID --signer-issuer URL

Files
-----
auditor-index.md            Start here: the bundle sorted by the five records auditors
                            ask for, what each file shows and what no file can show
scan.json, scan.sarif,      The scan: findings at every severity, suppressed ones
scan.html                   marked; scanDurationMs is 0 so two bundles of one tree match
sbom.cdx.json               CycloneDX SBOM of the MCP server packages (aak sbom)
aibom.cdx.json              CycloneDX AI-BOM (aak sbom --format aibom)
cbom.cdx.json               CycloneDX 1.7 cryptographic BOM (aak sbom --format cbom)
openvex.json                OpenVEX statements for those packages (aak vex)
frameworks/<key>.txt        Each compliance framework's controls (aak scan --compliance)
rules.json                  The rule bundle the scan ran (aak export-rules)
config/                     The .agent-audit-kit.yml and custom rule files the scan read
pins/                       The tool pin file and its comparison (aak verify)
feeds/                      The cached feeds' manifest, as aak update --export writes it

Docs: https://sattyamjjain.github.io/agent-audit-kit/docs/evidence/
"""


# ---- git and host ------------------------------------------------------------------------


def _git(project_root: Path, *args: str) -> str | None:
    """git's stdout, or None when git is missing, fails or takes too long.

    The repository's configuration chooses no program for git to run: `core.fsmonitor`
    is off and every filter driver emptied (`_safe_git`), since a scanned tree is not
    trusted to choose one.
    """
    try:
        proc = subprocess.run(
            safe_git_argv(project_root, *args), cwd=str(project_root), env=safe_git_env(),
            capture_output=True, text=True, timeout=_GIT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def _changed(listing: str, top: Path, exclude: frozenset[Path]) -> bool:
    """Whether `git status --porcelain -z` lists anything but the paths in `exclude`."""
    entries = iter(listing.split("\0"))
    for entry in entries:
        if len(entry) < 4:
            continue
        if entry[0] in "RC":
            next(entries, None)  # a rename or copy names its source next
        if (top / entry[3:]).resolve() not in exclude:
            return True
    return False


def git_state(project_root: Path, exclude: Sequence[Path] = ()) -> dict[str, Any] | None:
    """`{"commit": sha or None, "dirty": bool}` for the repository `project_root` is in,
    or None when it is in none (or git is not installed).

    `dirty` is whether anything under `project_root` differs from that commit,
    untracked files included and ignored files not, leaving out the paths in
    `exclude` (the bundle and predicate this run writes, so a second run in the
    same tree is not called dirty by the first run's output).
    """
    top = _git(project_root, "rev-parse", "--show-toplevel")
    if top is None:
        return None
    head = _git(project_root, "rev-parse", "--verify", "--quiet", "HEAD")
    listing = _git(project_root, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--", ".")
    skip = frozenset(path.resolve() for path in exclude)
    return {
        "commit": head.strip() if head else None,
        "dirty": True if listing is None else _changed(listing, Path(top.strip()), skip),
    }


def host_identity() -> dict[str, str]:
    """The host and user `--include-host` records; left out of a bundle by default."""
    try:
        user = getpass.getuser()
    except (KeyError, OSError, ImportError):  # no login name for this uid
        user = ""
    return {"name": platform.node(), "user": user, "os": platform.system(), "osVersion": platform.release()}


# ---- checking a bundle -------------------------------------------------------------------


@dataclass(frozen=True)
class Checked:
    """What `check_archive` found: the manifest, the signature if any, and every problem."""

    manifest: dict[str, Any]
    manifest_blob: bytes
    signature: bytes | None
    files: int
    problems: tuple[str, ...]


def _read_archive(path: Path) -> bytes:
    """The file, read once: a regular file of at most `MAX_BUNDLE_BYTES` (a FIFO or a
    device is refused before it is opened), through the scanners' capped reader."""
    from agent_audit_kit.scanners._helpers import read_bytes_capped

    try:
        return read_bytes_capped(path, MAX_BUNDLE_BYTES)
    except OSError as exc:
        raise EvidenceError(f"{path} cannot be read ({exc.strerror or exc})") from None


def _screen(infos: list[zipfile.ZipInfo]) -> None:
    """Refuse, before anything is decompressed, an archive larger than a bundle can be."""
    if len(infos) > MAX_MEMBERS:
        raise EvidenceError(f"the archive holds {len(infos):,} members; a bundle holds at most {MAX_MEMBERS:,}")
    declared = sum(info.file_size for info in infos)
    if declared > MAX_TOTAL_BYTES:
        raise EvidenceError(f"the archive declares {declared:,} bytes uncompressed, over {MAX_TOTAL_BYTES:,}")


def _member(archive: zipfile.ZipFile, info: zipfile.ZipInfo, problems: list[str]) -> bytes | None:
    """One member's bytes, or None with the reason in `problems` (a failed CRC, an
    encrypted member, a compression method Python cannot read).

    Read `_READ_STEP` at a time: `ZipFile.read` asks zlib for up to 2 GiB of output
    in one call, so a member whose header understates its size inflated whole
    before the declared size cut it. A bounded read stops at that size.
    """
    chunks: list[bytes] = []
    try:
        with archive.open(info) as handle:
            while True:
                chunk = handle.read(_READ_STEP)
                if not chunk:
                    break
                chunks.append(chunk)
    except (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError, EOFError) as exc:
        problems.append(f"{info.filename} cannot be read from the archive ({exc})")
        return None
    return b"".join(chunks)


def _manifest(blob: bytes | None) -> dict[str, Any]:
    if blob is None:
        raise EvidenceError(f"the archive holds no readable {MANIFEST_NAME}, so it is not an evidence bundle")
    if len(blob) > MAX_MANIFEST_BYTES:
        raise EvidenceError(f"{MANIFEST_NAME} is {len(blob):,} bytes, over {MAX_MANIFEST_BYTES:,}")
    try:
        doc = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise EvidenceError(f"{MANIFEST_NAME} is not JSON ({type(exc).__name__}: {exc})") from None
    if not isinstance(doc, dict) or doc.get("schemaVersion") != SCHEMA_VERSION:
        raise EvidenceError(f"{MANIFEST_NAME} is not an {SCHEMA_VERSION} manifest")
    rows = doc.get("files")
    if not isinstance(rows, list) or not all(_is_row(row) for row in rows):
        raise EvidenceError(f"{MANIFEST_NAME} does not list each file as path, sha256 and bytes")
    return doc


def _is_row(row: object) -> bool:
    return (
        isinstance(row, dict) and isinstance(row.get("path"), str)
        and isinstance(row.get("sha256"), str) and len(row["sha256"]) == 64 and set(row["sha256"]) <= _HEX64
        and type(row.get("bytes")) is int
    )


def _compare(rows: list[dict[str, Any]], members: Mapping[str, bytes | None], problems: list[str]) -> None:
    listed = Counter(row["path"] for row in rows)
    problems.extend(f"{name} is listed {count} times in {MANIFEST_NAME}" for name, count in sorted(listed.items())
                    if count > 1)
    for row in rows:
        name = row["path"]
        if name not in members:
            problems.append(f"{name} is listed in {MANIFEST_NAME} and missing from the archive")
            continue
        data = members[name]
        if data is None:
            continue  # its read failure is already a problem
        if len(data) != row["bytes"]:
            problems.append(f"{name} is {len(data):,} bytes; {MANIFEST_NAME} says {row['bytes']:,}")
        elif _sha256(data) != row["sha256"]:
            problems.append(f"{name} does not match its SHA-256 in {MANIFEST_NAME}")
    unlisted = sorted(set(members) - set(listed) - {MANIFEST_NAME, SIGNATURE_NAME})
    problems.extend(f"{name} is in the archive and not listed in {MANIFEST_NAME}" for name in unlisted)


def check_archive(path: Path) -> Checked:
    """Check every member of the bundle at `path` against its manifest.

    Raises:
        EvidenceError: the file is not a zip, is over a cap, or holds no
            `evidence-v1` manifest: nothing could be compared.
    """
    blob = _read_archive(path)
    try:
        archive = zipfile.ZipFile(io.BytesIO(blob))
    except (zipfile.BadZipFile, zlib.error, OSError, ValueError, EOFError) as exc:
        raise EvidenceError(f"{path.name} is not a zip archive ({exc})") from None
    problems: list[str] = []
    with archive:
        infos = archive.infolist()
        _screen(infos)
        counts = Counter(info.filename for info in infos)
        problems.extend(f"{name} appears {count} times in the archive" for name, count in sorted(counts.items())
                        if count > 1)
        # A name given twice is read from neither copy: which one a tool extracts is its own choice.
        members = {info.filename: _member(archive, info, problems) if counts[info.filename] == 1 else None
                   for info in infos}
    manifest_blob = members.pop(MANIFEST_NAME, None)
    manifest = _manifest(manifest_blob)
    signature = members.get(SIGNATURE_NAME)
    _compare(manifest["files"], members, problems)
    return Checked(manifest, manifest_blob or b"", signature, len(manifest["files"]), tuple(problems))
