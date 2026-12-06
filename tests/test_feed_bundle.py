"""`aak update --export` and `--import`: the offline feeds moved to a host with no network.

The bundle `--import` reads comes from somewhere else, so every test that hands it
a crafted archive also checks the destination afterwards: a refused import must
leave the feeds there byte for byte as they were, and no staging directory behind.
"""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import json
import socket
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit import bundle as release_bundle
from agent_audit_kit import feed_bundle
from agent_audit_kit.cli import cli
from agent_audit_kit.feed_bundle import BundleError, export_bundle, import_bundle

REPO = Path(__file__).resolve().parent.parent
SIGSTORE_FIXTURE = Path(__file__).parent / "fixtures" / "sigstore" / "v0.6.9"

needs_sigstore = pytest.mark.skipif(
    importlib.util.find_spec("sigstore") is None,
    reason='needs sigstore: pip install "agent-audit-kit[verify]" ([dev] pulls it in)',
)


def _feeds(generated_at: str = "2026-12-05T00:00:00Z") -> dict[str, Any]:
    """One small, parseable copy of each file a bundle carries."""
    return {
        "malicious_releases.json": {"generated_at": generated_at, "source": "test", "entries": [
            {"id": "MAL-T-1", "ecosystem": "PyPI", "name": "aak-bundle-evil", "versions": ["1.0.0"]}]},
        "advisories.json": {"generated_at": generated_at, "source": "test", "nvd": [], "launch": [], "entries": [
            {"id": "GHSA-test-0001", "ecosystem": "npm", "name": "aak-bundle-vuln", "ranges": [], "versions": ["1.0.0"],
             "fixed": [], "severity": "HIGH", "aliases": [], "modified": "", "url": ""}]},
        "runtime_advisories.json": {"generated_at": generated_at, "source": "test", "advisories": []},
        "vuln_db.json": {"npm": {"left-pad": {"affected": "<1.3.0"}}, "python": {}, "rust": {}},
    }


def _write_cache(directory: Path, generated_at: str = "2026-12-05T00:00:00Z") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    for name, doc in _feeds(generated_at).items():
        (directory / name).write_text(json.dumps(doc), encoding="utf-8")
    return directory


def _snapshot(directory: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted(directory.iterdir())} if directory.exists() else {}


@pytest.fixture()
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("a feed bundle opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture()
def exported(tmp_path: Path) -> Path:
    return export_bundle(tmp_path / "out" / "aak-feeds.tar.gz", _write_cache(tmp_path / "cache")).path


# ---- export ----------------------------------------------------------------------------------


def test_export_then_import_round_trips_with_no_network(tmp_path: Path, no_network: None) -> None:
    cache = _write_cache(tmp_path / "cache")
    done = export_bundle(tmp_path / "b.tar.gz", cache)
    installed = import_bundle(done.path, to=tmp_path / "dest")
    assert _snapshot(tmp_path / "dest") == _snapshot(cache)
    assert [f.name for f in installed.files] == sorted(_feeds())
    assert installed.checked == "SHA-256 matches b.tar.gz.sha256"
    assert (tmp_path / "b.tar.gz.sha256").read_text() == f"{done.sha256}  b.tar.gz\n"


def test_two_exports_of_one_cache_are_byte_identical(tmp_path: Path) -> None:
    cache = _write_cache(tmp_path / "cache")
    first = export_bundle(tmp_path / "a" / "b.tar.gz", cache).path.read_bytes()
    (cache / "vuln_db.json").touch()  # a newer mtime changes nothing: the time comes from the feeds
    second = export_bundle(tmp_path / "b" / "b.tar.gz", cache).path.read_bytes()
    assert first == second
    assert first[4:8] == b"\0\0\0\0"  # the gzip header's mtime
    with tarfile.open(fileobj=io.BytesIO(first), mode="r:gz") as tar:
        members = tar.getmembers()
    assert [m.name for m in members] == ["MANIFEST.json", *sorted(_feeds())]
    assert {(m.mode, m.uid, m.gid, m.uname, m.gname, m.type) for m in members} == {(0o644, 0, 0, "", "", tarfile.REGTYPE)}
    newest = datetime(2026, 12, 5, tzinfo=timezone.utc)  # the feeds' newest generated_at
    assert {m.mtime for m in members} == {int(newest.timestamp())}


def test_the_manifest_lists_each_file_and_matches_its_schema(exported: Path) -> None:
    with tarfile.open(exported, mode="r:gz") as tar:
        extracted = tar.extractfile("MANIFEST.json")
        assert extracted is not None
        manifest = json.loads(extracted.read())
    assert manifest["schemaVersion"] == "feed-bundle-v1"
    assert manifest["createdAt"] == "2026-12-05T00:00:00Z"
    assert manifest["ecosystems"] == ["PyPI", "npm"]
    rows = {row["name"]: row for row in manifest["files"]}
    blob = json.dumps(_feeds()["advisories.json"]).encode()
    assert rows["advisories.json"] == {"name": "advisories.json", "sha256": hashlib.sha256(blob).hexdigest(),
                                       "bytes": len(blob), "generatedAt": "2026-12-05T00:00:00Z",
                                       "source": "test", "entries": 1}
    assert rows["vuln_db.json"]["generatedAt"] == "" and rows["vuln_db.json"]["entries"] == 1
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((REPO / "schema" / "feed-bundle-v1.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(manifest)


def test_only_the_files_present_are_packed(tmp_path: Path) -> None:
    cache = _write_cache(tmp_path / "cache")
    (cache / "runtime_advisories.json").unlink()
    (cache / "vuln_db.json").unlink()
    done = export_bundle(tmp_path / "b.tar.gz", cache)
    assert [row["name"] for row in done.manifest["files"]] == ["advisories.json", "malicious_releases.json"]


def test_nothing_to_export_is_refused(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(BundleError, match="nothing to export: .* run aak update first"):
        export_bundle(tmp_path / "b.tar.gz", tmp_path / "empty")
    assert not (tmp_path / "b.tar.gz").exists()


def test_a_cache_file_that_does_not_parse_is_not_exported(tmp_path: Path) -> None:
    cache = _write_cache(tmp_path / "cache")
    (cache / "advisories.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(BundleError, match="advisories.json is not JSON"):
        export_bundle(tmp_path / "b.tar.gz", cache)
    assert not (tmp_path / "b.tar.gz").exists() and not (tmp_path / "b.tar.gz.sha256").exists()


# ---- import refusals ---------------------------------------------------------------------------


def _manifest_for(files: dict[str, bytes]) -> bytes:
    rows = [{"name": n, "sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b), "generatedAt": "",
             "source": "", "entries": 0} for n, b in sorted(files.items())]
    return json.dumps({"schemaVersion": "feed-bundle-v1", "files": rows}).encode()


def _archive(tmp_path: Path, members: list[tarfile.TarInfo | tuple[str, bytes]],
             fmt: int = tarfile.USTAR_FORMAT) -> Path:
    """A bundle of exactly `members` (a TarInfo for a non-file member), with a
    matching sidecar, as someone repacking a bundle would make it."""
    raw = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=fmt) as tar:
            for member in members:
                if isinstance(member, tarfile.TarInfo):
                    tar.addfile(member)
                else:
                    info = tarfile.TarInfo(member[0])
                    info.size = len(member[1])
                    tar.addfile(info, io.BytesIO(member[1]))
    path = tmp_path / "crafted.tar.gz"
    path.write_bytes(raw.getvalue())
    path.with_name(path.name + ".sha256").write_text(f"{hashlib.sha256(raw.getvalue()).hexdigest()}  crafted.tar.gz\n")
    return path


def _member(name: str, kind: bytes, **fields: Any) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    for key, value in fields.items():
        setattr(info, key, value)
    return info


def _good() -> dict[str, bytes]:
    return {"advisories.json": json.dumps(_feeds()["advisories.json"]).encode()}


@pytest.fixture()
def dest(tmp_path: Path) -> Path:
    """A destination already holding older feeds, which every refusal must leave alone."""
    return _write_cache(tmp_path / "dest", generated_at="2026-11-01T00:00:00Z")


def _refused(bundle: Path, dest: Path, match: str, **kwargs: Any) -> None:
    before = _snapshot(dest)
    with pytest.raises(BundleError, match=match):
        import_bundle(bundle, to=dest, **kwargs)
    assert _snapshot(dest) == before
    assert not [p for p in dest.iterdir() if p.name.startswith(".aak-import-")]


@pytest.mark.parametrize("kind, fields, what", [
    (tarfile.SYMTYPE, {"linkname": "/etc/passwd"}, "a symbolic link"),
    (tarfile.LNKTYPE, {"linkname": "MANIFEST.json"}, "a hard link"),
    (tarfile.CHRTYPE, {"devmajor": 1, "devminor": 3}, "a character device"),
    (tarfile.BLKTYPE, {"devmajor": 8, "devminor": 0}, "a block device"),
    (tarfile.DIRTYPE, {}, "a directory"),
    (tarfile.FIFOTYPE, {}, "a FIFO"),
], ids=["symlink", "hardlink", "chardev", "blockdev", "directory", "fifo"])
def test_a_member_that_is_not_a_regular_file_is_refused(
    tmp_path: Path, dest: Path, kind: bytes, fields: dict[str, Any], what: str,
) -> None:
    good = _good()
    bundle = _archive(tmp_path, [("MANIFEST.json", _manifest_for(good)), _member("advisories.json", kind, **fields)])
    _refused(bundle, dest, f"is {what}, not a regular file")


@pytest.mark.parametrize("name, match", [
    ("../advisories.json", "names a path outside the bundle's top level"),
    ("sub/advisories.json", "names a path outside the bundle's top level"),
    ("evil.py", "is not a feed file a bundle carries"),
], ids=["traversal", "nested", "unexpected"])
def test_a_member_name_outside_the_list_is_refused(tmp_path: Path, dest: Path, name: str, match: str) -> None:
    good = _good()
    bundle = _archive(tmp_path, [("MANIFEST.json", _manifest_for(good)), (name, good["advisories.json"])])
    _refused(bundle, dest, match)


def test_a_pax_header_is_refused_before_it_is_read(tmp_path: Path, dest: Path) -> None:
    """tarfile would read the extended header whole, whatever size it declares."""
    good = _good()
    long_name = "a" * 120
    bundle = _archive(tmp_path, [("MANIFEST.json", _manifest_for(good)), (long_name, b"x")], fmt=tarfile.PAX_FORMAT)
    _refused(bundle, dest, "is a PAX extended header, not a regular file")


def test_an_oversize_member_is_refused_before_it_is_read(tmp_path: Path, dest: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    good = _good()
    small = feed_bundle.FeedFile("advisories.json", 64, feed_bundle._advisories)
    monkeypatch.setitem(feed_bundle._BY_NAME, "advisories.json", small)
    bundle = _archive(tmp_path, [("MANIFEST.json", _manifest_for({"advisories.json": b"{}"})),
                                 ("advisories.json", good["advisories.json"])])
    _refused(bundle, dest, "over its cap of 64")


def test_the_total_is_capped(tmp_path: Path, dest: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    good = _good()
    monkeypatch.setattr(feed_bundle, "MAX_TOTAL_BYTES", 300)
    bundle = _archive(tmp_path, [("MANIFEST.json", _manifest_for(good)), ("advisories.json", good["advisories.json"])])
    _refused(bundle, dest, "or the 300 a bundle may hold")


def test_a_member_given_twice_is_refused(tmp_path: Path, dest: Path) -> None:
    good = _good()
    bundle = _archive(tmp_path, [("MANIFEST.json", _manifest_for(good)), ("advisories.json", good["advisories.json"]),
                                 ("advisories.json", good["advisories.json"])])
    _refused(bundle, dest, "appears twice")


def test_the_manifest_must_come_first(tmp_path: Path, dest: Path) -> None:
    good = _good()
    bundle = _archive(tmp_path, [("advisories.json", good["advisories.json"]), ("MANIFEST.json", _manifest_for(good))])
    _refused(bundle, dest, "a bundle starts with MANIFEST.json")


def test_a_tampered_digest_is_refused(tmp_path: Path, dest: Path) -> None:
    """Someone changed a feed and repacked it with a fresh sidecar, but not the
    manifest: its SHA-256 no longer matches."""
    good = _good()
    changed = good["advisories.json"].replace(b"aak-bundle-vuln", b"aak-bundle-vulX")
    bundle = _archive(tmp_path, [("MANIFEST.json", _manifest_for(good)), ("advisories.json", changed)])
    _refused(bundle, dest, "the SHA-256 of advisories.json does not match MANIFEST.json")


def test_a_bundle_changed_after_its_sidecar_is_refused(tmp_path: Path, exported: Path) -> None:
    dest = _write_cache(tmp_path / "dest2", generated_at="2026-11-01T00:00:00Z")
    blob = bytearray(exported.read_bytes())
    blob[-20] ^= 0xFF
    exported.write_bytes(bytes(blob))
    _refused(exported, dest, r"the bundle's SHA-256 is [0-9a-f]{64}, aak-feeds.tar.gz.sha256 says")


def test_a_size_that_differs_from_the_manifest_is_refused(tmp_path: Path, dest: Path) -> None:
    good = _good()
    padded = good["advisories.json"] + b" "
    bundle = _archive(tmp_path, [("MANIFEST.json", _manifest_for(good)), ("advisories.json", padded)])
    _refused(bundle, dest, "MANIFEST.json says")


def test_a_listed_file_the_archive_lacks_is_refused(tmp_path: Path, dest: Path) -> None:
    good = {**_good(), "vuln_db.json": b"{}"}
    bundle = _archive(tmp_path, [("MANIFEST.json", _manifest_for(good)), ("advisories.json", good["advisories.json"])])
    _refused(bundle, dest, "lists vuln_db.json, which the archive does not hold")


def test_an_unparseable_feed_is_refused_and_nothing_is_installed(tmp_path: Path, dest: Path) -> None:
    """The digest matches, so the file is what its maker packed: it still has to
    read as the feed it names. The good file packed beside it is not installed."""
    files = {"advisories.json": _good()["advisories.json"], "malicious_releases.json": b'{"entries": "not a list"}'}
    bundle = _archive(tmp_path, [("MANIFEST.json", _manifest_for(files)), *sorted(files.items())])
    _refused(bundle, dest, "malicious_releases.json does not parse as its feed")


def test_a_manifest_of_another_schema_is_refused(tmp_path: Path, dest: Path) -> None:
    bundle = _archive(tmp_path, [("MANIFEST.json", b'{"schemaVersion": "feed-bundle-v9", "files": []}')])
    _refused(bundle, dest, "is not a feed-bundle-v1 manifest")


def _repacked(tmp_path: Path, exported: Path, change: Any) -> Path:
    """`exported` with its tar stream changed by `change`, gzipped again with a fresh sidecar."""
    tar_bytes = change(gzip.decompress(exported.read_bytes()))
    path = tmp_path / "repacked.tar.gz"
    path.write_bytes(gzip.compress(tar_bytes))
    path.with_name(path.name + ".sha256").write_text(hashlib.sha256(path.read_bytes()).hexdigest())
    return path


def test_a_damaged_header_is_refused(tmp_path: Path, dest: Path, exported: Path) -> None:
    bundle = _repacked(tmp_path, exported, lambda b: b[:3] + b"X" + b[4:])
    _refused(bundle, dest, "a tar header's checksum does not match")


def test_an_archive_cut_inside_a_member_is_refused(tmp_path: Path, dest: Path, exported: Path) -> None:
    bundle = _repacked(tmp_path, exported, lambda b: b[:700])
    _refused(bundle, dest, "the archive ends inside a member")


def test_not_a_gzip_archive_is_refused(tmp_path: Path, dest: Path) -> None:
    bundle = tmp_path / "plain.tar.gz"
    bundle.write_bytes(b"PK\x03\x04 not gzip")
    _refused(bundle, dest, "not a readable gzip archive", sha256=hashlib.sha256(bundle.read_bytes()).hexdigest())


def test_an_older_bundle_is_refused_unless_allowed(tmp_path: Path) -> None:
    newer = _write_cache(tmp_path / "dest", generated_at="2026-12-06T00:00:00Z")
    old = export_bundle(tmp_path / "old.tar.gz", _write_cache(tmp_path / "old", "2026-12-01T00:00:00Z")).path
    _refused(old, newer, "advisories.json in the bundle was generated 2026-12-01T00:00:00Z, older than the copy")
    import_bundle(old, to=newer, allow_older=True)
    assert json.loads((newer / "advisories.json").read_text())["generated_at"] == "2026-12-01T00:00:00Z"


def test_a_newer_bundle_replaces_the_feeds(dest: Path, exported: Path) -> None:
    done = import_bundle(exported, to=dest)
    assert all(item.replaced for item in done.files)
    assert json.loads((dest / "malicious_releases.json").read_text())["generated_at"] == "2026-12-05T00:00:00Z"


def test_without_a_digest_or_a_signature_the_import_is_refused(tmp_path: Path, dest: Path, exported: Path) -> None:
    Path(str(exported) + ".sha256").unlink()
    _refused(exported, dest, "nothing to check the bundle against")
    digest = hashlib.sha256(exported.read_bytes()).hexdigest()
    assert import_bundle(exported, to=dest, sha256=digest.upper()).checked == "SHA-256 matches --sha256"


def test_a_wrong_sha256_option_wins_over_a_right_sidecar(dest: Path, exported: Path) -> None:
    _refused(exported, dest, "--sha256 says 0000", sha256="0" * 64)


def test_require_signature_refuses_an_unsigned_import(dest: Path, exported: Path) -> None:
    _refused(exported, dest, "--require-signature was given and no --signature", require_signature=True)


def test_the_default_destination_is_aak_home(tmp_path: Path, exported: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AAK_HOME", str(tmp_path / "aak"))
    assert import_bundle(exported).directory == tmp_path / "aak"
    assert (tmp_path / "aak" / "advisories.json").is_file()


# ---- signatures --------------------------------------------------------------------------------


def test_a_signature_is_checked_offline_under_the_release_tag(
    dest: Path, exported: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[int, Path, Any, bool]] = []

    def fake_verify(blob: bytes, signature: Path, policy: Any, *, offline: bool) -> tuple[bool, str]:
        calls.append((len(blob), signature, policy(), offline))
        return True, "sigstore verified · signed by someone"

    monkeypatch.setattr(release_bundle, "verify_file", fake_verify)
    monkeypatch.setattr(release_bundle, "_release_policy", lambda tag: f"release.yml@{tag}")
    signature = exported.with_name(exported.name + ".sigstore.json")
    signature.write_text("{}")
    result = CliRunner().invoke(cli, ["update", "--import", str(exported), "--to", str(dest),
                                      "--signature", str(signature), "--release-tag", "v1.2.3"])
    assert result.exit_code == 0, result.output
    assert calls == [(exported.stat().st_size, signature, "release.yml@v1.2.3", True)]
    assert "sigstore verified · signed by someone" in result.output


def test_a_failed_signature_installs_nothing(dest: Path, exported: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(release_bundle, "verify_file",
                        lambda *a, **k: (False, "sigstore verification failed: wrong signer"))
    signature = exported.with_name(exported.name + ".sigstore.json")
    signature.write_text("{}")
    _refused(exported, dest, "sigstore verification failed: wrong signer", signature=signature)


def test_without_sigstore_a_signature_cannot_be_checked(
    dest: Path, exported: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("sigstore", "sigstore.models", "sigstore.verify", "sigstore.errors"):
        monkeypatch.setitem(sys.modules, name, None)
    signature = exported.with_name(exported.name + ".sigstore.json")
    signature.write_text("{}")
    _refused(exported, dest, r'pip install "agent-audit-kit\[verify\]"', signature=signature)


@needs_sigstore
def test_the_shared_verifier_checks_a_release_file_and_its_tag() -> None:
    """`verify_file`, which `--import --signature` uses, on the v0.6.9 release asset
    tests/test_verify_bundle.py checks through `verify-bundle`."""
    blob = (SIGSTORE_FIXTURE / "sbom.cdx.json").read_bytes()
    signature = SIGSTORE_FIXTURE / "sbom.cdx.json.sigstore.json"
    ok, message = release_bundle.verify_file(blob, signature, lambda: release_bundle._release_policy("v0.6.9"),
                                             offline=True)
    assert ok, message
    ok, message = release_bundle.verify_file(blob, signature, lambda: release_bundle._release_policy("v0.6.8"),
                                             offline=True)
    assert not ok and "v0.6.8" in message


@needs_sigstore
def test_a_signature_of_another_file_is_refused(dest: Path, exported: Path) -> None:
    _refused(exported, dest, "sigstore verification failed",
             signature=SIGSTORE_FIXTURE / "sbom.cdx.json.sigstore.json")


# ---- the command -------------------------------------------------------------------------------


def test_the_command_round_trips_and_names_each_feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AAK_HOME", str(_write_cache(tmp_path / "cache")))
    bundle = tmp_path / "b.tar.gz"
    exported = CliRunner().invoke(cli, ["update", "--export", str(bundle), "--no-refresh"])
    assert exported.exit_code == 0, exported.output
    assert "advisories.json: 1 entries, generated 2026-12-05T00:00:00Z" in exported.output
    assert "Not signed (--sign signs it with Sigstore)" in exported.output
    imported = CliRunner().invoke(cli, ["update", "--import", str(bundle), "--to", str(tmp_path / "dest")])
    assert imported.exit_code == 0, imported.output
    assert "Checked b.tar.gz: SHA-256 matches b.tar.gz.sha256." in imported.output
    assert "only that it was not damaged on the way" in imported.output
    assert "malicious_releases.json: 1 entries, generated 2026-12-05T00:00:00Z" in imported.output


def test_a_refused_import_exits_2_and_says_nothing_changed(tmp_path: Path, dest: Path) -> None:
    bundle = tmp_path / "junk.tar.gz"
    bundle.write_bytes(b"junk")
    result = CliRunner().invoke(cli, ["update", "--import", str(bundle), "--to", str(dest)])
    assert result.exit_code == 2
    assert "Import refused: nothing to check the bundle against" in result.output
    assert f"Nothing was installed; the feeds in {dest} are as they were." in result.output


def test_a_failed_update_exports_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit.commands import update

    monkeypatch.setenv("AAK_HOME", str(_write_cache(tmp_path / "cache")))
    monkeypatch.setattr(update, "_refresh", lambda *a: False)
    result = CliRunner().invoke(cli, ["update", "--export", str(tmp_path / "b.tar.gz"), "--nvd-days", "0"])
    assert result.exit_code == 2
    assert "Not exported: the update failed" in result.output
    assert not (tmp_path / "b.tar.gz").exists()


def test_export_refreshes_first_unless_told_not_to(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit.commands import update

    monkeypatch.setenv("AAK_HOME", str(_write_cache(tmp_path / "cache")))
    refreshed: list[tuple[Any, ...]] = []
    monkeypatch.setattr(update, "_refresh", lambda *a: refreshed.append(a) or True)
    assert CliRunner().invoke(cli, ["update", "--export", str(tmp_path / "a.tar.gz"), "--nvd-days", "30"]).exit_code == 0
    assert [args[1] for args in refreshed] == [30]
    assert CliRunner().invoke(cli, ["update", "--export", str(tmp_path / "b.tar.gz"), "--no-refresh"]).exit_code == 0
    assert len(refreshed) == 1


@pytest.mark.parametrize("args, message", [
    (["--import", "B", "--nvd-days", "3"], "--import reads no network and refreshes nothing: drop --nvd-days"),
    (["--import", "B", "--ecosystems", "npm"], "drop --ecosystems"),
    (["--import", "B", "--no-refresh"], "drop --no-refresh"),
    (["--import", "B", "--export", "C"], "--export and --import are separate runs"),
    (["--sha256", "ab"], "--sha256: used only with --import"),
    (["--no-refresh"], "--no-refresh: used only with --export"),
    (["--export", "C", "--no-refresh", "--nvd-days", "3"], "--no-refresh exports the cache as it is: drop --nvd-days"),
    (["--import", "B", "--release-tag", "v1.0.0"], "say who signed the --signature; give it"),
    (["--import", "B", "--signer-identity", "a@b.c"], "--signer-identity and --signer-issuer go together"),
], ids=["import-nvd", "import-ecosystems", "import-no-refresh", "both", "sha256-alone", "no-refresh-alone",
        "no-refresh-nvd", "tag-no-signature", "identity-no-issuer"])
def test_options_that_do_not_belong_together_exit_2(tmp_path: Path, args: list[str], message: str) -> None:
    (tmp_path / "B").write_bytes(b"x")
    with_paths = [str(tmp_path / a) if a in ("B", "C") else a for a in args]
    result = CliRunner().invoke(cli, ["update", *with_paths])
    assert result.exit_code == 2, result.output
    assert message in result.output
