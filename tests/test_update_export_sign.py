"""`aak update --export --sign`: signing is opt-in, and needs the `verify` extra.

An export opens no connection beyond the update it runs first, so signing, which
reaches Sigstore's services and an OIDC provider, happens only with `--sign`. The
signing itself (`feed_bundle.sign_blob`) needs an identity no test has; these
tests stand a signer in for it and check what is written around it.
"""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from _sigstore_fake import OIDC_URL, SIGNED_JSON, FakeSigstore, install
from click.testing import CliRunner

from agent_audit_kit import feed_bundle
from agent_audit_kit.cli import cli
from agent_audit_kit.commands import update

FEED = {"generated_at": "2026-12-05T00:00:00Z", "source": "test", "entries": []}


@pytest.fixture()
def cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "aak"
    home.mkdir()
    (home / "malicious_releases.json").write_text(json.dumps(FEED), encoding="utf-8")
    monkeypatch.setenv("AAK_HOME", str(home))
    return home


def test_without_sigstore_sign_exits_2_with_the_hint_and_writes_nothing(
    tmp_path: Path, cache: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib.util

    real = importlib.util.find_spec
    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a: None if name == "sigstore" else real(name, *a))
    refreshed: list[object] = []
    monkeypatch.setattr(update, "_refresh", lambda *a: refreshed.append(a) or True)
    result = CliRunner().invoke(cli, ["update", "--export", str(tmp_path / "b.tar.gz"), "--sign"])
    assert result.exit_code == 2
    assert '--sign needs sigstore: pip install "agent-audit-kit[verify]". Nothing was exported.' in result.output
    assert refreshed == [] and not list(tmp_path.glob("b.tar.gz*"))


def test_by_default_the_bundle_is_not_signed_and_nothing_connects(
    tmp_path: Path, cache: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("an unsigned export opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(feed_bundle, "sign_blob", lambda blob: pytest.fail("signed without --sign"))
    before = set(sys.modules)
    result = CliRunner().invoke(cli, ["update", "--export", str(tmp_path / "b.tar.gz"), "--no-refresh"])
    assert result.exit_code == 0, result.output
    assert "Not signed (--sign signs it with Sigstore)" in result.output
    assert not (tmp_path / "b.tar.gz.sigstore.json").exists()
    assert not {name for name in set(sys.modules) - before if name.split(".")[0] == "sigstore"}


def test_sign_writes_the_signature_beside_the_bundle(tmp_path: Path, cache: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    signed: list[bytes] = []
    monkeypatch.setattr(update, "_require_sigstore", lambda: None)
    monkeypatch.setattr(feed_bundle, "sign_blob", lambda blob: signed.append(blob) or '{"signed": true}')
    result = CliRunner().invoke(cli, ["update", "--export", str(tmp_path / "b.tar.gz"), "--no-refresh", "--sign"])
    assert result.exit_code == 0, result.output
    assert signed == [(tmp_path / "b.tar.gz").read_bytes()]
    assert json.loads((tmp_path / "b.tar.gz.sigstore.json").read_text()) == {"signed": True}
    assert f"Signed with Sigstore: {tmp_path / 'b.tar.gz.sigstore.json'}." in result.output


def test_a_failed_signature_leaves_no_bundle(tmp_path: Path, cache: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_identity(blob: bytes) -> str:
        raise RuntimeError("no identity token")

    monkeypatch.setattr(update, "_require_sigstore", lambda: None)
    monkeypatch.setattr(feed_bundle, "sign_blob", no_identity)
    result = CliRunner().invoke(cli, ["update", "--export", str(tmp_path / "b.tar.gz"), "--no-refresh", "--sign"])
    assert result.exit_code == 2
    assert "Export failed while signing: RuntimeError: no identity token. Nothing was written." in result.output
    assert sorted(p.name for p in tmp_path.iterdir()) == ["aak"]


def test_an_unsigned_export_removes_a_signature_it_would_contradict(tmp_path: Path, cache: Path) -> None:
    stale = tmp_path / "b.tar.gz.sigstore.json"
    stale.write_text("{}")
    result = CliRunner().invoke(cli, ["update", "--export", str(tmp_path / "b.tar.gz"), "--no-refresh"])
    assert result.exit_code == 0, result.output
    assert not stale.exists()
    assert "Removed b.tar.gz.sigstore.json, left by an earlier export" in result.output


# ---- where the identity comes from (sign_blob, with sigstore faked) ---------------------------


@pytest.fixture()
def fake_sigstore(monkeypatch: pytest.MonkeyPatch) -> FakeSigstore:
    return install(monkeypatch)


def _no_terminal_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(feed_bundle, "_interactive", lambda: pytest.fail("asked for a terminal with an identity in hand"))


def test_an_ambient_identity_signs_without_a_browser(fake_sigstore: FakeSigstore, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_sigstore.token = "ci-token"
    _no_terminal_check(monkeypatch)
    assert feed_bundle.sign_blob(b"blob") == SIGNED_JSON
    assert fake_sigstore.signed == [("ci-token", b"blob")]
    assert fake_sigstore.browser == []


def test_without_one_a_terminal_may_sign_in_in_a_browser(fake_sigstore: FakeSigstore, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(feed_bundle, "_interactive", lambda: True)
    assert feed_bundle.sign_blob(b"blob") == SIGNED_JSON
    assert fake_sigstore.browser == [OIDC_URL]
    assert fake_sigstore.signed == [("browser-token", b"blob")]


@pytest.mark.parametrize(("error", "reason"), [
    (None, ""),
    ("GitHub: missing or insufficient OIDC token permissions", " (GitHub: missing or insufficient OIDC token permissions)"),
])
def test_without_one_or_a_terminal_it_refuses_at_once(
    fake_sigstore: FakeSigstore, monkeypatch: pytest.MonkeyPatch, error: str | None, reason: str,
) -> None:
    """No browser, no trust-root fetch, no wait: one line naming what the job needs."""
    fake_sigstore.error = error
    monkeypatch.setattr(feed_bundle, "_interactive", lambda: False)
    with pytest.raises(feed_bundle.NoSigningIdentity) as raised:
        feed_bundle.sign_blob(b"blob")
    assert str(raised.value) == feed_bundle.NO_SIGNING_IDENTITY + reason
    assert "id-token: write" in str(raised.value) and "\n" not in str(raised.value)
    assert fake_sigstore.browser == [] and fake_sigstore.signed == [] and fake_sigstore.trust_fetches == 0


@pytest.mark.parametrize(("stdin", "stdout", "expected"), [(True, True, True), (True, False, False),
                                                           (False, True, False), (None, True, False)])
def test_a_terminal_is_stdin_and_stdout_both(
    monkeypatch: pytest.MonkeyPatch, stdin: bool | None, stdout: bool, expected: bool,
) -> None:
    def stream(tty: bool | None) -> object:
        return None if tty is None else SimpleNamespace(isatty=lambda: tty)

    monkeypatch.setattr(sys, "stdin", stream(stdin))
    monkeypatch.setattr(sys, "stdout", stream(stdout))
    assert feed_bundle._interactive() is expected


def test_a_headless_export_without_an_identity_exits_2_before_the_download(
    tmp_path: Path, cache: Path, fake_sigstore: FakeSigstore, monkeypatch: pytest.MonkeyPatch,
) -> None:
    refreshed: list[object] = []
    monkeypatch.setattr(update, "_refresh", lambda *a: refreshed.append(a) or True)
    result = CliRunner().invoke(cli, ["update", "--export", str(tmp_path / "b.tar.gz"), "--sign"])  # no terminal
    assert result.exit_code == 2, result.output
    assert f"{feed_bundle.NO_SIGNING_IDENTITY}. Nothing was exported." in result.output
    assert refreshed == [] and not list(tmp_path.glob("b.tar.gz*"))
    assert fake_sigstore.browser == [] and fake_sigstore.trust_fetches == 0


def test_an_export_signs_with_the_ci_job_s_identity(
    tmp_path: Path, cache: Path, fake_sigstore: FakeSigstore,
) -> None:
    fake_sigstore.token = "ci-token"
    result = CliRunner().invoke(cli, ["update", "--export", str(tmp_path / "b.tar.gz"), "--no-refresh", "--sign"])
    assert result.exit_code == 0, result.output
    assert fake_sigstore.signed == [("ci-token", (tmp_path / "b.tar.gz").read_bytes())]
    assert (tmp_path / "b.tar.gz.sigstore.json").read_text() == SIGNED_JSON
