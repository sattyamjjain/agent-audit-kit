"""`aak evidence create` and `aak evidence verify`: one archive of what a scan produced.

A bundle is handed to someone else, so these tests check three things beyond
the contents: two runs on one tree write the same bytes, the manifest records
nothing about the machine it was made on unless asked, and `verify` fails on
any member that was changed, added, dropped or given twice.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from _sigstore_fake import OIDC_URL, SIGNED_JSON, FakeSigstore, install
from click.testing import CliRunner

from agent_audit_kit import evidence, malicious_feed
from agent_audit_kit.cli import cli
from agent_audit_kit.commands import evidence as evidence_cmd
from agent_audit_kit.output.frameworks import FRAMEWORK_KEYS

REPO = Path(__file__).resolve().parent.parent
EPOCH = "1765000000"  # 2025-12-06T05:46:40Z
CREATED = "2025-12-06T05:46:40Z"
CUSTOM_RULE_ID = "CUSTOM-ACME-NPX-UNPINNED-001"

_RULE_FILE = f"""schemaVersion: custom-rules-v1
rules:
  - id: {CUSTOM_RULE_ID}
    title: An @acme package launched through npx without a version
    severity: high
    target: mcp-server
    category: supply-chain
    remediation: Pin the package to a release.
    match:
      all:
        - {{ path: command, equals: npx }}
        - {{ path: "args[*]", regex: "^@acme/" }}
"""

_MCP = {"mcpServers": {"search": {"command": "npx", "args": ["-y", "@acme/search"]}}}

#: Every member a bundle of `project` holds, frameworks aside.
_MEMBERS = {
    "README.txt", "auditor-index.md", "manifest.json", "scan.json", "scan.sarif", "scan.html", "sbom.cdx.json", "aibom.cdx.json",
    "cbom.cdx.json", "openvex.json", "rules.json", "config/agent-audit-kit.yml",
    "config/custom-rules/01-acme.yml", "pins/tool-pins.json", "pins/verify.json",
}


@pytest.fixture(autouse=True)
def _pinned_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """`createdAt` from SOURCE_DATE_EPOCH, and the feeds' age measured from a fixed clock."""
    monkeypatch.setenv("SOURCE_DATE_EPOCH", EPOCH)
    monkeypatch.setattr(malicious_feed, "_utc_now", lambda: datetime(2026, 12, 7, tzinfo=timezone.utc))


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    """A project with an MCP config, a config naming a custom rule file, and a pin file."""
    root = tmp_path / "proj"
    (root / "rules").mkdir(parents=True)
    (root / ".mcp.json").write_text(json.dumps(_MCP), encoding="utf-8")
    (root / ".agent-audit-kit.yml").write_text("custom-rules: rules/\n", encoding="utf-8")
    (root / "rules" / "acme.yml").write_text(_RULE_FILE, encoding="utf-8")
    assert CliRunner().invoke(cli, ["pin", str(root)]).exit_code == 0
    return root


def _create(*args: str) -> Any:
    return CliRunner().invoke(cli, ["evidence", "create", *args])


def _verify(*args: str) -> Any:
    return CliRunner().invoke(cli, ["evidence", "verify", *args])


def _members(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {info.filename: archive.read(info) for info in archive.infolist()}


def _manifest(path: Path) -> dict[str, Any]:
    return json.loads(_members(path)["manifest.json"])


def _rezip(source: Path, target: Path, members: list[tuple[str, bytes]]) -> Path:
    """`members` as a zip at `target`, in that order, duplicates kept."""
    with zipfile.ZipFile(target, "w") as archive:
        for name, data in members:
            archive.writestr(name, data)
    assert source.exists()
    return target


# ---- create ------------------------------------------------------------------------------


def test_a_bundle_holds_every_report_and_its_manifest_lists_each(project: Path, tmp_path: Path) -> None:
    out = tmp_path / "evidence.zip"
    result = _create(str(project), "-o", str(out))
    assert result.exit_code == 0, result.output
    members = _members(out)
    assert _MEMBERS <= set(members)
    assert {f"frameworks/{key}.txt" for key in FRAMEWORK_KEYS} <= set(members)
    manifest = json.loads(members["manifest.json"])
    listed = {row["path"]: row for row in manifest["files"]}
    assert set(listed) == set(members) - {"manifest.json"}
    for name, row in listed.items():
        assert row == {"path": name, "sha256": hashlib.sha256(members[name]).hexdigest(), "bytes": len(members[name])}
    assert manifest["createdAt"] == CREATED
    assert manifest["scan"]["customRules"] == [CUSTOM_RULE_ID]
    assert manifest["config"]["customRuleFiles"] == [{"ruleIds": [CUSTOM_RULE_ID], "path": "config/custom-rules/01-acme.yml"}]
    assert members["config/custom-rules/01-acme.yml"] == (project / "rules" / "acme.yml").read_bytes()
    assert manifest["pins"] == {"pinFile": "present", "changes": 0, "ok": True}
    assert f"Evidence bundle written to {out}: {len(listed)} files, created {CREATED}" in result.output


def test_the_reports_are_the_commands_own(project: Path, tmp_path: Path) -> None:
    """Each report is the writer `aak scan`, `aak sbom` and `aak export-rules` use, not a copy."""
    from agent_audit_kit.bundle import bundle_bytes, bundle_sha256

    out = tmp_path / "evidence.zip"
    assert _create(str(project), "-o", str(out)).exit_code == 0
    members = _members(out)
    report = json.loads(members["scan.json"])
    assert report["schemaVersion"] == "json-v1" and report["summary"]["minSeverity"] == "info"
    assert report["summary"]["scanDurationMs"] == 0
    assert any(f["ruleId"] == CUSTOM_RULE_ID for f in report["findings"])
    sarif = json.loads(members["scan.sarif"])
    assert sarif["version"] == "2.1.0"
    html = members["scan.html"].decode()
    assert "2025-12-06" in html and "--fail-on critical" in html  # createdAt, and the default gate
    assert members["rules.json"] == bundle_bytes()
    aibom = json.loads(members["aibom.cdx.json"])
    assert {"name": "aak:rule-bundle-sha256", "value": bundle_sha256()} in aibom["metadata"]["properties"]
    for name in ("sbom.cdx.json", "aibom.cdx.json"):
        doc = json.loads(members[name])
        assert doc["specVersion"] == "1.7" and doc["metadata"]["timestamp"] == "2025-12-06T05:46:40+00:00"
    assert json.loads(members["openvex.json"])["timestamp"] == "2025-12-06T05:46:40+00:00"
    assert b"Controls with no finding:" in members["frameworks/soc2.txt"]


def test_two_runs_on_one_tree_are_byte_identical(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The default output lands in the project; the first run's file changes nothing in the second."""
    monkeypatch.chdir(project)
    assert _create(".").exit_code == 0
    first = (project / evidence_cmd.DEFAULT_OUTPUT).read_bytes()
    assert _create(".").exit_code == 0
    assert (project / evidence_cmd.DEFAULT_OUTPUT).read_bytes() == first
    with zipfile.ZipFile(io.BytesIO(first)) as archive:
        infos = archive.infolist()
    names = [info.filename for info in infos]
    assert names == sorted(names)
    assert {(info.date_time, info.external_attr >> 16, info.create_system, info.compress_type) for info in infos} == {
        ((2025, 12, 6, 5, 46, 40), 0o100644, 3, zipfile.ZIP_DEFLATED)
    }


def test_the_sbom_serial_follows_the_content(tmp_path: Path) -> None:
    from agent_audit_kit.output.sbom import emit_cyclonedx

    (tmp_path / ".mcp.json").write_text(json.dumps(_MCP), encoding="utf-8")
    when = datetime(2025, 12, 6, tzinfo=timezone.utc)
    pinned = emit_cyclonedx(tmp_path, aibom=True, timestamp=when)
    assert pinned == emit_cyclonedx(tmp_path, aibom=True, timestamp=when)
    later = emit_cyclonedx(tmp_path, aibom=True, timestamp=datetime(2025, 12, 7, tzinfo=timezone.utc))
    assert json.loads(later)["serialNumber"] != json.loads(pinned)["serialNumber"]
    assert emit_cyclonedx(tmp_path) != emit_cyclonedx(tmp_path)  # `aak sbom` keeps a fresh serial each run


def test_the_manifest_and_predicate_match_their_schemas(project: Path, tmp_path: Path) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    out, predicate = tmp_path / "evidence.zip", tmp_path / "predicate.json"
    result = _create(str(project), "-o", str(out), "--predicate", str(predicate))
    assert result.exit_code == 0, result.output
    members = _members(out)
    manifest = json.loads(members["manifest.json"])
    for name, doc in (("evidence-v1", manifest), ("evidence-predicate-v1", json.loads(predicate.read_text()))):
        schema = json.loads((REPO / "schema" / f"{name}.schema.json").read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator(schema).validate(doc)
    pred = json.loads(predicate.read_text())
    assert pred["manifestSha256"] == hashlib.sha256(members["manifest.json"]).hexdigest()
    assert pred["ruleBundleSha256"] == manifest["ruleBundle"]["sha256"]
    assert pred["scan"] == manifest["scan"]
    assert evidence.PREDICATE_TYPE in result.output


def test_the_manifest_names_no_path_host_or_user_unless_asked(project: Path, tmp_path: Path) -> None:
    out = tmp_path / "evidence.zip"
    assert _create(str(project), "-o", str(out)).exit_code == 0
    text = _members(out)["manifest.json"].decode()
    assert str(tmp_path) not in text and str(tmp_path.resolve()) not in text
    manifest = json.loads(text)
    assert "host" not in manifest and manifest["project"]["name"] == "proj"
    assert manifest["invocation"] == {"command": "aak evidence create", "config": ".agent-audit-kit.yml",
                                      "frameworks": "all", "signed": False, "includeHost": False}
    assert _create(str(project), "-o", str(out), "--include-host").exit_code == 0
    assert set(_manifest(out)["host"]) == {"name", "user", "os", "osVersion"}


def test_the_advisory_tier_and_the_framework_choice_follow_the_flags(project: Path, tmp_path: Path) -> None:
    out = tmp_path / "evidence.zip"
    assert _create(str(project), "-o", str(out), "--framework", "soc2", "--framework", "hipaa").exit_code == 0
    manifest = _manifest(out)
    assert manifest["scan"]["advisoryHidden"] > 0
    assert {n for n in _members(out) if n.startswith("frameworks/")} == {"frameworks/hipaa.txt", "frameworks/soc2.txt"}
    assert manifest["invocation"]["frameworks"] == ["hipaa", "soc2"]
    (project / ".agent-audit-kit.yml").write_text("custom-rules: rules/\ninclude-advisory: true\n", encoding="utf-8")
    assert _create(str(project), "-o", str(out)).exit_code == 0
    assert _manifest(out)["scan"]["advisoryHidden"] == 0


def test_a_config_link_out_of_the_project_is_not_copied(project: Path, tmp_path: Path) -> None:
    outside = tmp_path / "elsewhere.yml"
    outside.write_text("rules: AAK-MCP-001\n", encoding="utf-8")
    (project / ".agent-audit-kit.yml").unlink()
    (project / ".agent-audit-kit.yml").symlink_to(outside)
    out = tmp_path / "evidence.zip"
    assert _create(str(project), "-o", str(out)).exit_code == 0
    assert "config/agent-audit-kit.yml" not in _members(out)
    assert _manifest(out)["config"]["file"] == {"source": ".agent-audit-kit.yml",
                                                "notCopied": "it resolves outside the project"}


def test_the_cached_feeds_manifest_is_filed_when_the_scan_read_the_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent_audit_kit.feed_bundle import cache_manifest, manifest_bytes

    home = tmp_path / "aak-home"
    home.mkdir()
    (home / "malicious_releases.json").write_text(json.dumps({
        "generated_at": "2026-12-05T00:00:00Z", "source": "test",
        "entries": [{"id": "MAL-T-1", "ecosystem": "PyPI", "name": "aak-evidence-evil", "versions": ["1.0.0"]}],
    }), encoding="utf-8")
    monkeypatch.setenv("AAK_HOME", str(home))
    proj = tmp_path / "p"
    proj.mkdir()
    out = tmp_path / "evidence.zip"
    assert _create(str(proj), "-o", str(out)).exit_code == 0
    members = _members(out)
    assert members["feeds/feed-bundle-manifest.json"] == manifest_bytes(cache_manifest(home))
    manifest = json.loads(members["manifest.json"])
    assert manifest["feeds"] == {"feedBundleManifest": "feeds/feed-bundle-manifest.json"}
    assert manifest["dataFeeds"]["maliciousReleases"]["origin"] == "cached"


def test_a_project_without_pins_or_config_still_bundles(tmp_path: Path) -> None:
    out = tmp_path / "evidence.zip"
    assert _create(str(tmp_path), "-o", str(out)).exit_code == 0
    manifest = _manifest(out)
    assert manifest["pins"] == {"pinFile": "missing"}
    assert manifest["config"] == {"file": None, "customRuleFiles": []}
    assert manifest["feeds"] == {"feedBundleManifest": None}


def test_an_unreadable_pin_file_is_recorded_not_fatal(project: Path, tmp_path: Path) -> None:
    (project / ".agent-audit-kit" / "tool-pins.json").write_text("{not json", encoding="utf-8")
    out = tmp_path / "evidence.zip"
    _create(str(project), "-o", str(out))
    pins = json.loads(_members(out)["pins/verify.json"])
    assert pins["pinFile"] == "unreadable" and pins["ok"] is False


def test_an_incomplete_scan_is_written_and_exits_1(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    out = tmp_path / "evidence.zip"
    result = _create(str(tmp_path), "-o", str(out))
    assert result.exit_code == 1, result.output
    assert "INCOMPLETE: the bundle was written" in result.output
    assert _manifest(out)["scan"]["complete"] is False
    assert _verify(str(out)).exit_code == 0


def test_a_malformed_source_date_epoch_writes_nothing(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "yesterday")
    out = tmp_path / "evidence.zip"
    result = _create(str(project), "-o", str(out))
    assert result.exit_code == 2 and not out.exists()
    assert "SOURCE_DATE_EPOCH must be a whole number of seconds" in result.output


def test_a_bad_config_writes_nothing(project: Path, tmp_path: Path) -> None:
    (project / ".agent-audit-kit.yml").write_text("fail-on: sometimes\n", encoding="utf-8")
    out = tmp_path / "evidence.zip"
    result = _create(str(project), "-o", str(out))
    assert result.exit_code == 2 and not out.exists()
    assert "Nothing was written" in result.output


def test_the_default_output_refuses_a_link(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me", encoding="utf-8")
    (project / evidence_cmd.DEFAULT_OUTPUT).symlink_to(victim)
    monkeypatch.chdir(project)
    result = _create(".")
    assert result.exit_code == 2
    assert f"{evidence_cmd.DEFAULT_OUTPUT} is a symlink" in result.output
    assert victim.read_text(encoding="utf-8") == "keep me"


def test_the_config_s_network_checks_are_not_run(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import agent_audit_kit.verification as verification

    monkeypatch.setattr(verification, "verify_findings", lambda *a, **k: pytest.fail("a network check ran"))
    (project / ".agent-audit-kit.yml").write_text("custom-rules: rules/\nverify-secrets: true\n", encoding="utf-8")
    result = _create(str(project), "-o", str(tmp_path / "e.zip"))
    assert result.exit_code == 0
    assert "verify-secrets is ignored: only the command line sets it" in result.output
    policy = tmp_path / "acme.yml"
    policy.write_text("schemaVersion: policy-v1\nname: acme\ndefaults: {verify-secrets: true}\n", encoding="utf-8")
    monkeypatch.setenv("AAK_ORG_POLICY", str(policy))
    result = _create(str(project), "-o", str(tmp_path / "f.zip"))
    assert result.exit_code == 0
    assert "verify-secrets in the org policy are not run" in result.output


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_the_git_commit_and_dirty_flag_leave_this_run_s_output_out(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def git(*args: str) -> str:
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=project,
                              check=True, capture_output=True, text=True).stdout.strip()

    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", "init")
    head = git("rev-parse", "HEAD")
    monkeypatch.chdir(project)
    assert _create(".").exit_code == 0
    assert _create(".", "--predicate", "predicate.json").exit_code == 0  # both outputs are untracked now
    assert _manifest(project / evidence_cmd.DEFAULT_OUTPUT)["project"]["git"] == {"commit": head, "dirty": False}
    (project / "new.txt").write_text("x", encoding="utf-8")
    assert _create(".").exit_code == 0
    assert _manifest(project / evidence_cmd.DEFAULT_OUTPUT)["project"]["git"] == {"commit": head, "dirty": True}


def test_outside_a_repository_git_is_null(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GIT_DIR", raising=False)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert evidence.git_state(tmp_path) is None


# ---- sign --------------------------------------------------------------------------------


@pytest.fixture()
def ci_signer(monkeypatch: pytest.MonkeyPatch) -> FakeSigstore:
    """sigstore faked, with an ambient CI identity."""
    fake = install(monkeypatch)
    fake.token = "ci-token"
    return fake


def test_sign_puts_the_manifest_signature_in_the_archive(
    project: Path, tmp_path: Path, ci_signer: FakeSigstore,
) -> None:
    out = tmp_path / "evidence.zip"
    result = _create(str(project), "-o", str(out), "--sign")
    assert result.exit_code == 0, result.output
    members = _members(out)
    assert ci_signer.signed == [("ci-token", members["manifest.json"])]
    assert ci_signer.browser == []
    assert members[evidence.SIGNATURE_NAME] == SIGNED_JSON.encode()
    assert _manifest(out)["invocation"]["signed"] is True
    assert "Signed with Sigstore" in result.output


@pytest.mark.parametrize("error", [None, "GitHub: missing or insufficient OIDC token permissions"])
def test_sign_without_an_identity_or_a_terminal_exits_2_before_the_scan(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: str | None,
) -> None:
    from agent_audit_kit import feed_bundle

    fake = install(monkeypatch)
    fake.error = error
    monkeypatch.setattr(evidence_cmd, "run_scan", lambda **_k: pytest.fail("scanned without a signing identity"))
    out = tmp_path / "evidence.zip"
    result = _create(str(project), "-o", str(out), "--sign")  # CliRunner's stdin and stdout are no terminal
    assert result.exit_code == 2, result.output
    assert feed_bundle.NO_SIGNING_IDENTITY in result.output and "Nothing was written." in result.output
    assert not out.exists() and fake.browser == [] and fake.trust_fetches == 0


def test_sign_on_a_terminal_without_an_identity_signs_in_in_a_browser(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent_audit_kit import feed_bundle

    fake = install(monkeypatch)
    monkeypatch.setattr(feed_bundle, "_interactive", lambda: True)
    out = tmp_path / "evidence.zip"
    assert _create(str(project), "-o", str(out), "--sign").exit_code == 0
    assert fake.browser == [OIDC_URL]
    assert fake.signed == [("browser-token", _members(out)["manifest.json"])]


def test_sign_without_sigstore_writes_nothing(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(evidence_cmd, "_sigstore_installed", lambda: False)
    out = tmp_path / "evidence.zip"
    result = _create(str(project), "-o", str(out), "--sign")
    assert result.exit_code == 2 and not out.exists()
    assert 'pip install "agent-audit-kit[verify]"' in result.output


def test_a_failed_signature_writes_nothing(
    project: Path, tmp_path: Path, ci_signer: FakeSigstore, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent_audit_kit import feed_bundle

    def fail(_blob: bytes) -> str:
        raise RuntimeError("no identity")

    monkeypatch.setattr(feed_bundle, "sign_blob", fail)
    out = tmp_path / "evidence.zip"
    result = _create(str(project), "-o", str(out), "--sign")
    assert result.exit_code == 2 and not out.exists()
    assert "Signing failed: RuntimeError: no identity" in result.output


# ---- verify ------------------------------------------------------------------------------


@pytest.fixture()
def bundle(project: Path, tmp_path: Path) -> Path:
    out = tmp_path / "evidence.zip"
    assert _create(str(project), "-o", str(out)).exit_code == 0
    return out


def test_verify_round_trips(bundle: Path) -> None:
    result = _verify(str(bundle))
    assert result.exit_code == 0, result.output
    assert f"against manifest.json: created {CREATED} by AgentAuditKit" in result.output


@pytest.mark.filterwarnings("ignore:Duplicate name:UserWarning")  # the `twice` case writes one on purpose
@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ("byte", "scan.json does not match its SHA-256 in manifest.json"),
        ("size", "scan.json is "),
        ("drop", "scan.json is listed in manifest.json and missing from the archive"),
        ("add", "extra.txt is in the archive and not listed in manifest.json"),
        ("twice", "scan.json appears 2 times in the archive"),
    ],
)
def test_verify_fails_on_a_changed_bundle(bundle: Path, tmp_path: Path, change: str, problem: str) -> None:
    members = list(_members(bundle).items())
    data = dict(members)["scan.json"]
    edited = {
        "byte": [(n, (data[:-1] + b"X") if n == "scan.json" else d) for n, d in members],
        "size": [(n, data + b" " if n == "scan.json" else d) for n, d in members],
        "drop": [(n, d) for n, d in members if n != "scan.json"],
        "add": [*members, ("extra.txt", b"x")],
        "twice": [*members, ("scan.json", data)],
    }[change]
    result = _verify(str(_rezip(bundle, tmp_path / "changed.zip", edited)))
    assert result.exit_code == 1, result.output
    assert problem in result.output


def test_a_damaged_member_is_a_problem_not_a_crash(bundle: Path, tmp_path: Path) -> None:
    raw = bytearray(bundle.read_bytes())
    with zipfile.ZipFile(bundle) as archive:
        info = archive.getinfo("README.txt")
    start = info.header_offset + 30 + len(info.filename.encode())  # no extra field: `pack` writes none
    raw[start + info.compress_size // 2] ^= 0xFF  # a byte of the compressed data
    changed = tmp_path / "damaged.zip"
    changed.write_bytes(bytes(raw))
    result = _verify(str(changed))
    assert result.exit_code == 1, result.output
    assert "README.txt cannot be read from the archive" in result.output


@pytest.mark.parametrize(
    ("make", "message"),
    [
        (lambda p: p.write_bytes(b"not a zip"), "is not a zip archive"),
        (lambda p: _rezip(p, p, [("scan.json", b"{}")]), "holds no readable manifest.json"),
        (lambda p: _rezip(p, p, [("manifest.json", b'{"schemaVersion": "evidence-v9", "files": []}')]),
         "is not an evidence-v1 manifest"),
        (lambda p: _rezip(p, p, [("manifest.json", b'{"schemaVersion": "evidence-v1", "files": [{"path": 1}]}')]),
         "does not list each file as path, sha256 and bytes"),
    ],
)
def test_verify_cannot_read_what_is_not_a_bundle(tmp_path: Path, make: Any, message: str) -> None:
    target = tmp_path / "x.zip"
    target.write_bytes(b"")
    make(target)
    result = _verify(str(target))
    assert result.exit_code == 2, result.output
    assert message in result.output


def test_verify_refuses_an_archive_larger_than_a_bundle_before_reading_it(
    bundle: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(evidence, "MAX_MEMBERS", 3)
    assert "a bundle holds at most 3" in _verify(str(bundle)).output
    monkeypatch.setattr(evidence, "MAX_MEMBERS", 2_000)
    monkeypatch.setattr(evidence, "MAX_TOTAL_BYTES", 1_000)
    result = _verify(str(bundle))
    assert result.exit_code == 2 and "uncompressed, over 1,000" in result.output
    monkeypatch.setattr(evidence, "MAX_BUNDLE_BYTES", 10)
    assert "cannot be read (larger than 10 bytes)" in _verify(str(bundle)).output


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this platform")
def test_verify_does_not_wait_on_a_fifo(tmp_path: Path) -> None:
    fifo = tmp_path / "evidence.zip"
    os.mkfifo(fifo)
    result = _verify(str(fifo))
    assert result.exit_code == 2 and "not a regular file" in result.output


def test_a_member_cannot_inflate_past_its_declared_size(tmp_path: Path) -> None:
    """A member whose headers understate its size is read to that size and no further.

    64 MiB of zeros deflate to about 64 KiB. Declared as 10 bytes, `ZipFile.read`
    inflated all 64 MiB in one zlib call before cutting it to 10; the bounded read
    holds at most one step.
    """
    import tracemalloc

    target = tmp_path / "bomb.zip"
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("big.txt", b"\0" * (64 << 20))
    raw = bytearray(target.read_bytes())
    with zipfile.ZipFile(target) as archive:
        info = archive.getinfo("big.txt")
    central = raw.rfind(b"PK\x01\x02")
    raw[central + 24:central + 28] = (10).to_bytes(4, "little")  # the central directory's uncompressed size
    raw[info.header_offset + 22:info.header_offset + 26] = (10).to_bytes(4, "little")
    target.write_bytes(bytes(raw))
    problems: list[str] = []
    with zipfile.ZipFile(target) as archive:
        tracemalloc.start()
        try:
            got = evidence._member(archive, archive.getinfo("big.txt"), problems)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    assert got is None and "big.txt cannot be read from the archive" in problems[0]  # its CRC is the 64 MiB's
    assert peak < 8 << 20, f"peak {peak:,} bytes"


def test_verify_signature_needs_the_signer(bundle: Path) -> None:
    result = _verify(str(bundle), "--signature")
    assert result.exit_code == 2 and "--signer-identity and --signer-issuer" in result.output
    result = _verify(str(bundle), "--signer-identity", "me@example.com", "--signer-issuer", "https://issuer")
    assert result.exit_code == 2 and "add --signature" in result.output


def test_verify_signature_on_an_unsigned_bundle_fails(bundle: Path) -> None:
    result = _verify(str(bundle), "--signature", "--signer-identity", "me@example.com",
                     "--signer-issuer", "https://issuer")
    assert result.exit_code == 1 and "holds no manifest.json.sigstore.json" in result.output


def test_verify_signature_checks_the_manifest_bytes_under_the_named_signer(
    project: Path, tmp_path: Path, ci_signer: FakeSigstore, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent_audit_kit import bundle as release_bundle

    out = tmp_path / "evidence.zip"
    assert _create(str(project), "-o", str(out), "--sign").exit_code == 0
    calls: list[tuple[bytes, bytes, Any, bool]] = []

    def fake_verify(blob: bytes, signature: Path, policy: Any, *, offline: bool) -> tuple[bool, str]:
        calls.append((blob, signature.read_bytes(), policy(), offline))
        return True, "sigstore verified · signed by me@example.com"

    monkeypatch.setattr(release_bundle, "verify_file", fake_verify)
    monkeypatch.setattr(release_bundle, "identity_policy", lambda identity, issuer: (identity, issuer))
    result = _verify(str(out), "--signature", "--signer-identity", "me@example.com",
                     "--signer-issuer", "https://issuer", "--offline")
    assert result.exit_code == 0, result.output
    assert calls == [(_members(out)["manifest.json"], b'{"signed": true}', ("me@example.com", "https://issuer"), True)]
    assert "Signature: sigstore verified · signed by me@example.com." in result.output
    monkeypatch.setattr(release_bundle, "verify_file", lambda *a, **k: (False, "sigstore verification failed: wrong signer"))
    result = _verify(str(out), "--signature", "--signer-identity", "x", "--signer-issuer", "y")
    assert result.exit_code == 1 and "wrong signer" in result.output


def test_an_unsigned_check_mentions_a_signature_it_did_not_check(
    project: Path, tmp_path: Path, ci_signer: FakeSigstore,
) -> None:
    out = tmp_path / "evidence.zip"
    assert _create(str(project), "-o", str(out), "--sign").exit_code == 0
    result = _verify(str(out))
    assert result.exit_code == 0 and "--signature with --signer-identity and --signer-issuer" in result.output


@pytest.mark.skipif(importlib.util.find_spec("sigstore") is not None, reason="checks the message without sigstore")
def test_verify_signature_without_sigstore_exits_2(
    project: Path, tmp_path: Path, ci_signer: FakeSigstore, monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = tmp_path / "evidence.zip"
    assert _create(str(project), "-o", str(out), "--sign").exit_code == 0
    monkeypatch.setattr(evidence_cmd, "_sigstore_installed", lambda: False)
    result = _verify(str(out), "--signature", "--signer-identity", "x", "--signer-issuer", "y")
    assert result.exit_code == 2 and 'pip install "agent-audit-kit[verify]"' in result.output


def test_a_bundle_opens_no_connection(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("aak evidence opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    out = tmp_path / "evidence.zip"
    assert _create(str(project), "-o", str(out)).exit_code == 0
    assert _verify(str(out)).exit_code == 0
