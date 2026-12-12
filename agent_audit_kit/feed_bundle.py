"""Feed bundles: the offline feeds `aak update` caches, packed for a host with no network.

A scan judges known-malicious releases and published advisories only as well as
the feeds it reads are fresh, and calls a feed stale three days after it was
built (`malicious_feed.DEFAULT_MAX_FEED_AGE_DAYS`). `aak update` refreshes them
over the network, so a host with none had no supported way to stay current. This
module is that way:

- `export_bundle` (`aak update --export BUNDLE`) packs the feed files present in
  `paths.aak_home()` into one archive, writes `BUNDLE.sha256` beside it and, with
  `--sign` and the `verify` extra, `BUNDLE.sigstore.json`. It reads no network
  itself; `--sign` is the one network use it adds (`sign_blob`).
- `import_bundle` (`aak update --import BUNDLE`) checks the archive, unpacks it
  into a staging directory, checks every file, and only then moves the files over
  the cached ones. It never opens a connection: a signature is checked against
  the trust root that ships with sigstore.

The archive
-----------
A gzip-compressed POSIX ustar archive. `MANIFEST.json` comes first, then each
feed file sorted by name. Every member is a regular file with mode 0644, uid and
gid 0, no user or group name, and the bundle's `createdAt` (the newest
`generated_at` among its files) as its mtime; the gzip header carries no file
name and mtime 0. So two exports of the same cache are byte-identical. The
manifest (`schema/feed-bundle-v1.schema.json`) lists each file's SHA-256, size,
the `generated_at` and `source` it records and its entry count.

Reading a bundle from somewhere else
------------------------------------
The archive is untrusted input until its digest or signature says otherwise,
and the checks run in this order:

1. The file is a regular file of at most `MAX_BUNDLE_BYTES`, read once into
   memory, so what is checked is what is unpacked.
2. Its SHA-256 matches `--sha256`, else the `BUNDLE.sha256` sidecar. A sidecar
   that travelled with the bundle shows only that the file was not damaged on
   the way; who made it is what `--signature` shows. With neither a digest nor a
   signature the import is refused.
3. With `--signature`, the Sigstore bundle verifies for this file under the
   policy the caller builds (`bundle.verify_file`): this project's release
   workflow at `--release-tag`, or `--signer-identity` from `--signer-issuer`.
4. The archive is read by `_members`, never by `tarfile`, which reads a PAX or
   GNU long-name header whole into memory whatever size it declares. Refused
   before any byte of a member is read: a member that is not a regular file (a
   symbolic or hard link, a device, a directory, a FIFO, an extension header), a
   name with a path separator or `..`, a name that is not `MANIFEST.json` or one
   of the five feed files (`kev.json`, CISA's KEV catalog, from 0.7.4: an older
   release refuses a bundle that carries it), a name given twice, a manifest that does not come
   first, more members than a bundle has, a member over its cap (`FEED_FILES`),
   and a total past `MAX_TOTAL_BYTES`.
5. Each file's size and SHA-256 match the manifest, every listed file is
   present, and each parses through the loader a scan reads it with.
6. A file whose `generated_at` is older than the cached copy's is refused unless
   `allow_older` (a replayed old bundle would otherwise roll the feeds back).
7. Each file is moved over its cached copy (`os.replace`, never a write through
   a link). Until this step nothing in the destination has changed, so a refused
   import leaves the old feeds in place.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any, Callable, Iterator, Protocol

from agent_audit_kit import __version__
from agent_audit_kit.paths import aak_home

__all__ = [
    "AGE_CHECKED",
    "BundleError",
    "PartialInstall",
    "Exported",
    "FEED_FILES",
    "FeedInfo",
    "Installed",
    "MANIFEST_NAME",
    "MAX_BUNDLE_BYTES",
    "MAX_TOTAL_BYTES",
    "NO_SIGNING_IDENTITY",
    "NoSigningIdentity",
    "SCHEMA_VERSION",
    "ambient_identity",
    "cache_manifest",
    "check_signing_identity",
    "export_bundle",
    "import_bundle",
    "manifest_bytes",
    "sidecar_path",
    "sign_blob",
    "signature_path",
]

SCHEMA_VERSION = "feed-bundle-v1"
MANIFEST_NAME = "MANIFEST.json"
#: The manifest names at most five files; anything near this is not one.
MAX_MANIFEST_BYTES = 1_000_000
#: What every member together may decompress to, and what the archive file may weigh.
MAX_TOTAL_BYTES = 500_000_000
MAX_BUNDLE_BYTES = MAX_TOTAL_BYTES
_MAX_SIDECAR_BYTES = 4096
_CHUNK = 1 << 20
_BLOCK = 512
_HEX64 = re.compile(r"[0-9a-f]{64}")


class BundleError(ValueError):
    """A bundle that cannot be written or installed; the message says why."""


class PartialInstall(BundleError):
    """A move into the destination failed after others had succeeded; the message
    names the files already installed."""


@dataclass(frozen=True)
class FeedInfo:
    """What a feed file records about itself, read through its loader."""

    generated_at: str
    source: str
    entries: int
    ecosystems: tuple[str, ...] = ()


def _json(blob: bytes, name: str) -> Any:
    try:
        return json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise BundleError(f"{name} is not JSON ({type(exc).__name__}: {exc})") from None


def _malicious(blob: bytes, path: Path) -> FeedInfo:
    from agent_audit_kit import malicious_feed

    feed = malicious_feed.parse_feed(_json(blob, path.name), "cached", path)
    return FeedInfo(feed.generated_at, feed.source, feed.entry_count, tuple(sorted(feed.raw)))


def _advisories(blob: bytes, path: Path) -> FeedInfo:
    from agent_audit_kit import advisory_feed

    feed = advisory_feed.parse_feed(_json(blob, path.name), "cached", path)
    entries = sum(len(rows) for names in feed.raw.values() for rows in names.values()) + len(feed.launch)
    return FeedInfo(feed.generated_at, feed.source, entries, tuple(sorted(feed.raw)))


def _kev(blob: bytes, path: Path) -> FeedInfo:
    """CISA's KEV catalog as `aak update` caches it: `read_at` is when it was read, the
    time an import compares with the cached copy's."""
    from agent_audit_kit import advisory_feed

    data = _json(blob, path.name)
    catalog = advisory_feed.parse_kev(data, "cached", path)
    source = str(data.get("source") or advisory_feed.KEV_URL) + f" (catalog {catalog.catalog_version})"
    return FeedInfo(catalog.read_at, source, catalog.entries)


def _runtime(blob: bytes, path: Path) -> FeedInfo:
    from agent_audit_kit.scanners import runtime_advisories

    parsed = runtime_advisories.parse_advisories(_json(blob, path.name), "cached")
    return FeedInfo(parsed.generated_at, parsed.source, sum(len(rows) for rows in parsed.by_subject.values()))


def _vuln_db(blob: bytes, path: Path) -> FeedInfo:
    """The vulnerability database: a map of registry to packages (and lists such as
    `dmca_blocklist`). It records no time, so it is never judged older or newer."""
    data = _json(blob, path.name)
    if not isinstance(data, dict) or not all(isinstance(v, (dict, list)) for v in data.values()):
        raise BundleError(f"{path.name} is not a vulnerability database (a map of registry to packages)")
    return FeedInfo("", "", sum(len(v) for v in data.values() if isinstance(v, dict)))


@dataclass(frozen=True)
class FeedFile:
    """One file a bundle may carry: its name in the cache, its cap, and its loader."""

    name: str
    max_bytes: int
    describe: Callable[[bytes, Path], FeedInfo]


def _advisory_cap() -> int:
    from agent_audit_kit.advisory_feed import MAX_FEED_BYTES

    return MAX_FEED_BYTES + MAX_FEED_BYTES // 10


def _kev_cap() -> int:
    from agent_audit_kit.advisory_feed import KEV_MAX_BYTES

    return KEV_MAX_BYTES


#: The files a bundle may carry, sorted by name. The malicious-release cap is a
#: guess until a release measures a full rebuild (the npm export alone listed
#: 222,857 records on 2026-10-28); the advisory cap is the cut `aak update`
#: applies plus 10%; the KEV catalog's is the most `aak update` reads
#: (`advisory_feed.KEV_MAX_BYTES`); the two small files are far below theirs.
FEED_FILES: tuple[FeedFile, ...] = (
    FeedFile("advisories.json", _advisory_cap(), _advisories),
    FeedFile("kev.json", _kev_cap(), _kev),
    FeedFile("malicious_releases.json", 400_000_000, _malicious),
    FeedFile("runtime_advisories.json", 2_000_000, _runtime),
    FeedFile("vuln_db.json", 2_000_000, _vuln_db),
)
_BY_NAME = {spec.name: spec for spec in FEED_FILES}
#: The files a scan judges for age (`malicious_feed.STALE_CHECKED_FEEDS`).
AGE_CHECKED = frozenset({"advisories.json", "malicious_releases.json"})


def describe(spec: FeedFile, blob: bytes, path: Path) -> FeedInfo:
    """`spec.describe`, with any loader refusal as a `BundleError` naming the file."""
    try:
        return spec.describe(blob, path)
    except BundleError:
        raise
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise BundleError(f"{spec.name} does not parse as its feed ({type(exc).__name__}: {exc})") from None


def sidecar_path(bundle: Path) -> Path:
    """`BUNDLE.sha256`, in `sha256sum` format."""
    return bundle.with_name(bundle.name + ".sha256")


def signature_path(bundle: Path) -> Path:
    """`BUNDLE.sigstore.json`, the name release assets use."""
    return bundle.with_name(bundle.name + ".sigstore.json")


# ---- export -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Exported:
    path: Path
    sha256: str
    size: int
    manifest: dict[str, Any]
    signature: Path | None
    removed_signature: bool


def _read_cache_file(path: Path, cap: int) -> bytes | None:
    """A cache file's bytes, None when it is absent; refused when it is not a regular
    file or is over `cap`."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise BundleError(f"{path} is not a regular file")
    if st.st_size > cap:
        raise BundleError(f"{path} is {st.st_size:,} bytes, over the {cap:,} a bundle carries")
    with open(path, "rb") as handle:
        blob = handle.read(cap + 1)
    if len(blob) > cap:
        raise BundleError(f"{path} grew past the {cap:,} bytes a bundle carries while it was read")
    return blob


def _parse_time(text: str) -> datetime | None:
    from agent_audit_kit.malicious_feed import parse_generated_at

    return parse_generated_at(text)


def _created_at(rows: list[dict[str, Any]], mtimes: list[float]) -> datetime:
    """The newest `generatedAt` of the files, else the newest file's mtime: a time
    the cache decides, so exporting it twice gives the same bytes."""
    times = [t for t in (_parse_time(row["generatedAt"]) for row in rows) if t is not None]
    if times:
        return max(times).replace(microsecond=0)
    return datetime.fromtimestamp(int(max(mtimes)), tz=timezone.utc)


def _manifest(source: Path) -> tuple[dict[str, Any], list[tuple[str, bytes]]]:
    rows: list[dict[str, Any]] = []
    members: list[tuple[str, bytes]] = []
    mtimes: list[float] = []
    ecosystems: set[str] = set()
    for spec in FEED_FILES:
        path = source / spec.name
        blob = _read_cache_file(path, spec.max_bytes)
        if blob is None:
            continue
        info = describe(spec, blob, path)
        rows.append({
            "name": spec.name, "sha256": hashlib.sha256(blob).hexdigest(), "bytes": len(blob),
            "generatedAt": info.generated_at, "source": info.source, "entries": info.entries,
        })
        members.append((spec.name, blob))
        mtimes.append(os.stat(path).st_mtime)
        ecosystems.update(info.ecosystems)
    if not rows:
        names = ", ".join(spec.name for spec in FEED_FILES)
        raise BundleError(f"nothing to export: {source} holds none of {names}; run aak update first")
    created = _created_at(rows, mtimes)
    manifest = {
        "schemaVersion": SCHEMA_VERSION,
        "tool": "AgentAuditKit",
        "aakVersion": __version__,
        "createdAt": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": rows,
        "ecosystems": sorted(ecosystems),
    }
    return manifest, members


def _write_archive(out: IO[bytes], members: list[tuple[str, bytes]], mtime: int) -> None:
    """The deterministic tar.gz the module docstring describes."""
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, compresslevel=9, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, blob in members:
                info = tarfile.TarInfo(name)
                info.size, info.mtime, info.mode = len(blob), mtime, 0o644
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.type = tarfile.REGTYPE
                tar.addfile(info, io.BytesIO(blob))


def _new_file(directory: Path, prefix: str) -> tuple[int, Path]:
    fd, name = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=directory)
    return fd, Path(name)


def _write_beside(target: Path, data: bytes) -> None:
    """`data` as the whole of `target`: a new file beside it, synced, renamed over it."""
    fd, temp = _new_file(target.parent, f".{target.name}.")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(temp, 0o644)
        os.replace(temp, target)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """`MANIFEST.json` as an export writes it: sorted keys, two-space indent, one final newline."""
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")


def cache_manifest(source: Path | None = None) -> dict[str, Any]:
    """The `MANIFEST.json` an export of `source` (`paths.aak_home()`) would carry, without
    writing a bundle: each cached feed file's SHA-256, size, `generatedAt`, source and
    entry count. `aak evidence create` files it as the provenance of the feeds a scan
    read from the cache. Raises BundleError, as an export does, when the cache holds no
    feed file or one does not parse as its feed."""
    return _manifest(source or aak_home())[0]


def export_bundle(
    target: Path,
    source: Path | None = None,
    *,
    sign: bool = False,
    signer: Callable[[bytes], str] | None = None,
) -> Exported:
    """Pack the feed files in `source` (`paths.aak_home()`) into `target`.

    Writes `target`, `target.sha256` and, with `sign`, `target.sigstore.json`
    (`signer`, `sign_blob` by default, returns the Sigstore bundle's JSON). The
    archive is built and signed before anything is renamed into place, so a
    refusal or a failed signature leaves no new file behind. An older
    `target.sigstore.json` that would not match an unsigned export is removed.
    """
    manifest, feeds = _manifest(source or aak_home())
    mtime = int(datetime.strptime(manifest["createdAt"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = _new_file(target.parent, f".{target.name}.")
    try:
        with os.fdopen(fd, "wb") as out:
            _write_archive(out, [(MANIFEST_NAME, manifest_bytes(manifest)), *feeds], mtime)
            out.flush()
            os.fsync(out.fileno())
        blob = temp.read_bytes()
        digest = hashlib.sha256(blob).hexdigest()
        signed = (signer or sign_blob)(blob) if sign else None
        os.chmod(temp, 0o644)
        os.replace(temp, target)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    _write_beside(sidecar_path(target), f"{digest}  {target.name}\n".encode("utf-8"))
    removed = False
    if signed is not None:
        _write_beside(signature_path(target), signed.encode("utf-8"))
    elif signature_path(target).is_file():
        signature_path(target).unlink()
        removed = True
    return Exported(target, digest, len(blob), manifest, signature_path(target) if signed else None, removed)


#: What `--sign` says when it has no identity and no terminal to ask for one.
NO_SIGNING_IDENTITY = (
    "No signing identity found: --sign needs the CI job's OIDC identity (on GitHub Actions, "
    "`permissions: id-token: write`; on GitLab CI, an `id_tokens` entry named SIGSTORE_ID_TOKEN with "
    "`aud: sigstore`), or a terminal for Sigstore's browser sign-in"
)


class NoSigningIdentity(BundleError):
    """`--sign` found no ambient OIDC identity and stdin or stdout is not a terminal,
    so nothing was signed, no browser was opened and nothing waited for one."""


def _interactive() -> bool:
    """stdin and stdout are both a terminal, where a person can finish a browser sign-in."""
    try:
        return bool(sys.stdin and sys.stdin.isatty() and sys.stdout and sys.stdout.isatty())
    except (AttributeError, ValueError):  # a stream replaced or closed
        return False


def ambient_identity() -> str | None:
    """The OIDC token to sign with, or None when the browser sign-in may run.

    The token is the CI job's, found by sigstore's own detection
    (`sigstore.oidc.detect_credential`: GitHub Actions, GitLab CI, Buildkite,
    CircleCI, GCP). Without one, None when stdin and stdout are both a terminal,
    so `sign_blob` starts Sigstore's browser sign-in; otherwise `NoSigningIdentity`.
    A headless job used to reach that sign-in and wait on it until the job timed
    out. A CI job whose token cannot be read (GitHub Actions without `id-token:
    write`) counts as having none, its reason added to the message. In GitHub
    Actions the detection itself requests the token from the job's endpoint.

    Raises:
        NoSigningIdentity: no token, and not on a terminal.
        ImportError: sigstore is not installed (the `verify` extra).
    """
    from sigstore.oidc import IdentityError, detect_credential

    try:
        token, reason = detect_credential(), ""
    except IdentityError as exc:
        token, reason = None, " ".join(str(exc).split())
    if token:
        return str(token)
    if _interactive():
        return None
    raise NoSigningIdentity(NO_SIGNING_IDENTITY + (f" ({reason})" if reason else ""))


def check_signing_identity() -> None:
    """Raise `NoSigningIdentity` now, before a long download or scan, when `sign_blob`
    would have no identity later; the token found here is not kept."""
    ambient_identity()


def sign_blob(blob: bytes) -> str:
    """Sign `blob` with Sigstore, keyless; the Sigstore bundle as JSON.

    Network: an OIDC identity (`ambient_identity`: the CI job's, else, only on a
    terminal, the browser sign-in Sigstore's OAuth flow starts), then the trust
    root from Sigstore's TUF repository, a signing certificate from Fulcio and an
    entry in Rekor. The identity is settled first, so a job with none stops
    before any Sigstore service is asked anything.

    Raises:
        NoSigningIdentity: no ambient identity and no terminal.
        ImportError: sigstore is not installed (the `verify` extra).
    """
    from sigstore.models import ClientTrustConfig
    from sigstore.oidc import IdentityToken, Issuer
    from sigstore.sign import SigningContext

    token = ambient_identity()
    trust = ClientTrustConfig.production()
    identity = IdentityToken(token) if token else Issuer(trust.signing_config.get_oidc_url()).identity_token()
    with SigningContext.from_trust_config(trust).signer(identity) as signer:
        return str(signer.sign_artifact(blob).to_json())


# ---- import -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class InstalledFile:
    name: str
    info: FeedInfo
    replaced: bool


@dataclass(frozen=True)
class Installed:
    directory: Path
    files: tuple[InstalledFile, ...]
    sha256: str
    checked: str


def _read_bundle(bundle: Path) -> bytes:
    try:
        st = os.stat(bundle)
    except OSError as exc:
        raise BundleError(f"{bundle} cannot be read ({exc.strerror or exc})") from None
    if not stat.S_ISREG(st.st_mode):
        raise BundleError(f"{bundle} is not a regular file")
    if st.st_size > MAX_BUNDLE_BYTES:
        raise BundleError(f"{bundle} is {st.st_size:,} bytes, over the {MAX_BUNDLE_BYTES:,} a bundle may be")
    with open(bundle, "rb") as handle:
        blob = handle.read(MAX_BUNDLE_BYTES + 1)
    if len(blob) > MAX_BUNDLE_BYTES:
        raise BundleError(f"{bundle} grew past {MAX_BUNDLE_BYTES:,} bytes while it was read")
    return blob


def _sidecar_digest(bundle: Path) -> str | None:
    """The digest `BUNDLE.sha256` states, None when there is no such file."""
    path = sidecar_path(bundle)
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_SIDECAR_BYTES:
        raise BundleError(f"{path.name} is not a sha256sum line")
    words = path.read_bytes()[:_MAX_SIDECAR_BYTES].decode("ascii", errors="replace").split()
    if not words or not _HEX64.fullmatch(words[0].lower()):
        raise BundleError(f"{path.name} does not start with a SHA-256")
    return words[0].lower()


def _check_integrity(
    bundle: Path, blob: bytes, sha256: str | None, signature: Path | None, policy: Callable[[], Any] | None,
) -> str:
    """Steps 2 and 3 of the module docstring; what was checked, for the summary."""
    digest = hashlib.sha256(blob).hexdigest()
    expected: str | None
    if sha256 is not None:
        expected, said_by = sha256.strip().lower(), "--sha256"
        if not _HEX64.fullmatch(expected):
            raise BundleError("--sha256 takes 64 hexadecimal digits")
    else:
        expected, said_by = _sidecar_digest(bundle), sidecar_path(bundle).name
    if expected is not None and expected != digest:
        raise BundleError(f"the bundle's SHA-256 is {digest}, {said_by} says {expected}")
    checked = [f"SHA-256 matches {said_by}"] if expected is not None else []
    if signature is not None:
        from agent_audit_kit import bundle as release_bundle

        ok, message = release_bundle.verify_file(
            blob, signature, policy or (lambda: release_bundle._release_policy(None)), offline=True)
        if not ok:
            raise BundleError(message)
        checked.append(message)
    if not checked:
        raise BundleError(f"nothing to check the bundle against: keep {sidecar_path(bundle).name} beside it, "
                          "pass --sha256, or pass --signature")
    return "; ".join(checked)


def _octal(field: bytes, what: str) -> int:
    text = field.replace(b"\0", b" ").strip()
    if not text:
        return 0
    if not re.fullmatch(rb"[0-7]{1,12}", text):
        raise BundleError(f"a tar header's {what} is not an octal number")
    return int(text, 8)


class _Reader(Protocol):
    """What the archive reader needs of a stream: `gzip.GzipFile`, in practice."""

    def read(self, size: int = -1, /) -> bytes: ...


_TYPE_NAMES = {b"1": "a hard link", b"2": "a symbolic link", b"3": "a character device", b"4": "a block device",
               b"5": "a directory", b"6": "a FIFO", b"7": "a contiguous file", b"x": "a PAX extended header",
               b"g": "a PAX global header", b"L": "a GNU long-name header", b"K": "a GNU long-link header"}


def _header(block: bytes) -> tuple[str, int]:
    """A ustar header's member name and size, refusing everything but a regular file."""
    stored = _octal(block[148:156], "checksum")
    if stored != sum(block[:148]) + 8 * 32 + sum(block[156:]):
        raise BundleError("a tar header's checksum does not match: not a ustar archive, or a damaged one")
    if block[257:265] != b"ustar\x0000":
        raise BundleError("not a POSIX ustar archive")
    raw_name = block[0:100].split(b"\0", 1)[0]
    try:
        name = raw_name.decode("ascii")
    except UnicodeDecodeError:
        raise BundleError("a member's name is not ASCII") from None
    kind = block[156:157]
    if kind not in (b"0", b"\0"):
        what = _TYPE_NAMES.get(kind, f"of tar type {kind!r}")
        raise BundleError(f"member {name!r} is {what}, not a regular file")
    if "/" in name or "\\" in name or ".." in name or block[345:500].strip(b"\0"):
        raise BundleError(f"member {name!r} names a path outside the bundle's top level")
    if block[157:257].strip(b"\0"):
        raise BundleError(f"member {name!r} names a link target")
    return name, _octal(block[124:136], "size")


def _read(stream: _Reader, size: int) -> bytes:
    """Up to `size` decompressed bytes; a stream gzip cannot read is a BundleError."""
    try:
        return stream.read(size)
    except (OSError, EOFError, zlib.error) as exc:
        raise BundleError(f"the bundle is not a readable gzip archive ({type(exc).__name__}: {exc})") from None


def _read_exact(stream: _Reader, size: int) -> bytes:
    data = _read(stream, size)
    if len(data) != size:
        raise BundleError("the archive ends inside a member")
    return data


def _members(stream: _Reader) -> Iterator[tuple[str, int]]:
    """Each member's name and size, the stream left at its data; stops at the end block.

    The caller reads exactly `size` bytes of data before asking for the next one;
    the padding after the data is skipped here.
    """
    pending = 0
    while True:
        if pending:
            _read_exact(stream, pending)
        block = _read(stream, _BLOCK)
        if len(block) < _BLOCK:
            raise BundleError("the archive ends without its end-of-archive block")
        if block == b"\0" * _BLOCK:
            return
        name, size = _header(block)
        pending = -size % _BLOCK
        yield name, size


@dataclass(frozen=True)
class _Listed:
    sha256: str
    size: int


def _parse_manifest(data: bytes) -> dict[str, _Listed]:
    doc = _json(data, MANIFEST_NAME)
    if not isinstance(doc, dict) or doc.get("schemaVersion") != SCHEMA_VERSION:
        raise BundleError(f"{MANIFEST_NAME} is not a {SCHEMA_VERSION} manifest")
    files = doc.get("files")
    if not isinstance(files, list) or not 1 <= len(files) <= len(FEED_FILES):
        raise BundleError(f"{MANIFEST_NAME} must list 1 to {len(FEED_FILES)} files")
    listed: dict[str, _Listed] = {}
    for row in files:
        name = row.get("name") if isinstance(row, dict) else None
        if name not in _BY_NAME or name in listed:
            raise BundleError(f"{MANIFEST_NAME} lists {name!r}, which is not a feed file or is listed twice")
        digest, size = row.get("sha256"), row.get("bytes")
        if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            raise BundleError(f"{MANIFEST_NAME} gives {name} no SHA-256")
        if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= _BY_NAME[name].max_bytes:
            raise BundleError(f"{MANIFEST_NAME} gives {name} a size that is not one it may have")
        listed[name] = _Listed(digest, size)
    return listed


def _stage(stream: _Reader, size: int, path: Path) -> str:
    """Copy `size` bytes of member data into a new file at `path`; its SHA-256."""
    digest = hashlib.sha256()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o644)
    with os.fdopen(fd, "wb") as out:
        left = size
        while left:
            chunk = _read_exact(stream, min(_CHUNK, left))
            digest.update(chunk)
            out.write(chunk)
            left -= len(chunk)
        out.flush()
        os.fsync(out.fileno())
    return digest.hexdigest()


def _unpack(blob: bytes, staging: Path) -> list[str]:
    """Step 4 and the digest half of step 5: the feed files staged, by name."""
    listed: dict[str, _Listed] | None = None
    seen: list[str] = []
    total = 0
    stream = gzip.GzipFile(fileobj=io.BytesIO(blob), mode="rb")
    for name, size in _members(stream):
        if len(seen) > len(FEED_FILES):
            raise BundleError(f"the archive holds more than the {len(FEED_FILES) + 1} members a bundle has")
        if listed is None and name != MANIFEST_NAME:
            raise BundleError(f"the first member is {name!r}; a bundle starts with {MANIFEST_NAME}")
        if name in seen:
            raise BundleError(f"member {name!r} appears twice")
        if name != MANIFEST_NAME and name not in _BY_NAME:
            raise BundleError(f"member {name!r} is not a feed file a bundle carries")
        cap = MAX_MANIFEST_BYTES if listed is None else _BY_NAME[name].max_bytes
        total += size
        if size > cap or total > MAX_TOTAL_BYTES:
            raise BundleError(f"member {name!r} is {size:,} bytes, over its cap of {cap:,} "
                              f"or the {MAX_TOTAL_BYTES:,} a bundle may hold")
        seen.append(name)
        if listed is None:
            listed = _parse_manifest(_read_exact(stream, size))
            continue
        row = listed.get(name)
        if row is None:
            raise BundleError(f"member {name!r} is not listed in {MANIFEST_NAME}")
        if size != row.size:
            raise BundleError(f"{name} is {size:,} bytes; {MANIFEST_NAME} says {row.size:,}")
        if _stage(stream, size, staging / name) != row.sha256:
            raise BundleError(f"the SHA-256 of {name} does not match {MANIFEST_NAME}")
    if listed is None:
        raise BundleError(f"the archive is empty: no {MANIFEST_NAME}")
    missing = sorted(set(listed) - set(seen))
    if missing:
        raise BundleError(f"{MANIFEST_NAME} lists {', '.join(missing)}, which the archive does not hold")
    return sorted(listed)


def _cached_time(path: Path, spec: FeedFile) -> datetime | None:
    """When the copy a scan reads now was generated, None when there is none it
    would read (absent, unreadable, unparseable) or it records no time."""
    try:
        blob = _read_cache_file(path, spec.max_bytes)
        info = describe(spec, blob, path) if blob is not None else None
    except (BundleError, OSError):
        return None
    return _parse_time(info.generated_at) if info is not None else None


def _check_not_older(names: list[str], infos: dict[str, FeedInfo], dest: Path) -> None:
    for name in names:
        cached = _cached_time(dest / name, _BY_NAME[name])
        if cached is None:
            continue
        new = _parse_time(infos[name].generated_at)
        if new is None or new < cached:
            when = infos[name].generated_at or "at no stated time"
            raise BundleError(f"{name} in the bundle was generated {when}, older than the copy in {dest} "
                              f"({cached.strftime('%Y-%m-%dT%H:%M:%SZ')}); pass --allow-older to install it anyway")


def _install(names: list[str], staging: Path, dest: Path) -> list[bool]:
    """Step 7. Every target is checked first, so a directory in the way refuses the
    whole import before anything moves."""
    for name in names:
        try:
            if stat.S_ISDIR(os.lstat(dest / name).st_mode):
                raise BundleError(f"{dest / name} is a directory")
        except FileNotFoundError:
            pass
    replaced: list[bool] = []
    for name in names:
        existed = os.path.lexists(dest / name)
        try:
            os.replace(staging / name, dest / name)
        except OSError as exc:
            if not replaced:
                raise BundleError(f"{name} could not be moved into {dest} ({exc.strerror or exc})") from None
            done = ", ".join(names[:len(replaced)])
            raise PartialInstall(f"{name} could not be moved into {dest} ({exc.strerror or exc}) after "
                                 f"{done} had been; run the import again") from None
        replaced.append(existed)
    return replaced


def import_bundle(
    bundle: Path,
    *,
    to: Path | None = None,
    sha256: str | None = None,
    signature: Path | None = None,
    policy: Callable[[], Any] | None = None,
    require_signature: bool = False,
    allow_older: bool = False,
) -> Installed:
    """Check `bundle` and install its feed files into `to` (`paths.aak_home()`).

    Raises BundleError, with nothing in `to` changed, for every refusal the module
    docstring lists. `policy` builds the Sigstore identity policy for `signature`
    (`bundle._release_policy(None)`, this project's release workflow at any
    version tag, when None).
    """
    if require_signature and signature is None:
        raise BundleError("--require-signature was given and no --signature")
    blob = _read_bundle(bundle)
    checked = _check_integrity(bundle, blob, sha256, signature, policy)
    dest = to or aak_home()
    if dest.exists() and not dest.is_dir():
        raise BundleError(f"{dest} is not a directory")
    dest.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".aak-import-", dir=dest))
    try:
        names = _unpack(blob, staging)
        infos = {name: describe(_BY_NAME[name], (staging / name).read_bytes(), staging / name) for name in names}
        if not allow_older:
            _check_not_older(names, infos, dest)
        replaced = _install(names, staging, dest)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    files = tuple(InstalledFile(name, infos[name], was) for name, was in zip(names, replaced))
    return Installed(dest, files, hashlib.sha256(blob).hexdigest(), checked)
