"""Tests for the `aak watch-cve` NVD feed (agent_audit_kit.feeds).

One feed is registered (nvd, the NVD 2.0 API). Its network call is opt-in behind
`--online` / `run_watch(online=True)`; every test here runs offline. Covers: parsing
a committed NVD 2.0 response, exit 2 for the removed stub feeds and for `--emit`
(removed in 0.9.0, so Click rejects it), the JSON-lines output and what
`--dry-run` leaves unrecorded, and that no network call happens without the flag.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit import feeds

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "nvd" / "nvd_2_0_mcp_sample.json"


@pytest.fixture(autouse=True)
def _isolate_state(tmp_path, monkeypatch):
    """Keep every test off the real ~/.agent-audit-kit and off the network."""
    monkeypatch.setenv("AAK_HOME", str(tmp_path))
    monkeypatch.setenv("AAK_NVD_CACHE", str(tmp_path / "nvd-cache.json"))
    monkeypatch.setattr(feeds, "_ONLINE", False)


def test_parse_nvd_fixture_offline() -> None:
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    entries = feeds._parse_nvd(payload)
    assert [e["cve_id"] for e in entries] == ["CVE-2026-19516", "CVE-2026-19337"]
    grafana = entries[0]
    assert grafana["url"] == "https://nvd.nist.gov/vuln/detail/CVE-2026-19516"
    assert "X-Grafana-URL" in grafana["title"]      # English description, not Spanish
    assert grafana["published"] == "2026-08-11T06:17:13.433"


def test_parse_nvd_tolerates_missing_fields() -> None:
    assert feeds._parse_nvd({}) == []
    assert feeds._parse_nvd({"vulnerabilities": [{"cve": {}}, {}]}) == []


def test_only_nvd_is_registered() -> None:
    assert sorted(feeds.FEED_REGISTRY) == ["nvd"]


@pytest.mark.parametrize("removed", ["ox", "cert-cc", "thaicert", "ironplate"])
def test_a_removed_feed_exits_2_before_fetching(removed: str, capsys, monkeypatch) -> None:
    # nvd beside it does not rescue the run: nothing is fetched and no state is written.
    fetched: list[str] = []
    monkeypatch.setitem(feeds.FEED_REGISTRY, "nvd", lambda f: fetched.append(f) or [])
    rc = feeds.run_watch(
        feed_ids=["nvd", removed], interval_seconds=1,
        max_iterations=1, dry_run=False, online=False,
    )
    assert rc == 2
    assert fetched == []
    assert not feeds._state_file().exists()
    err = capsys.readouterr().err
    assert f"unknown feed '{removed}' ({removed} was listed by earlier releases" in err
    assert "available: nvd" in err


def test_a_typo_feed_exits_2_without_the_removal_note(capsys) -> None:
    rc = feeds.run_watch(feed_ids=["nvdd"], interval_seconds=1, max_iterations=1, dry_run=True)
    assert rc == 2
    err = capsys.readouterr().err
    assert "unknown feed 'nvdd'; available: nvd" in err
    assert "earlier releases" not in err


def test_no_feed_exits_2(capsys) -> None:
    assert feeds.run_watch(feed_ids=[], interval_seconds=1, max_iterations=1, dry_run=True) == 2
    assert "no feed requested; available: nvd" in capsys.readouterr().err


def test_run_watch_takes_no_emit() -> None:
    """0.9.0 removed `emit` with the CLI option it served."""
    import inspect

    assert "emit" not in inspect.signature(feeds.run_watch).parameters
    assert not hasattr(feeds, "EMIT_REMOVED")


def _entries(*ids: str) -> list[dict]:
    return [{"cve_id": i, "title": f"t {i}", "url": f"u/{i}"} for i in ids]


def test_new_entries_print_as_json_lines_and_are_recorded(capsys, monkeypatch) -> None:
    monkeypatch.setitem(feeds.FEED_REGISTRY, "nvd", lambda f: _entries("CVE-1", "CVE-2"))
    assert feeds.run_watch(feed_ids=["nvd"], interval_seconds=1, max_iterations=1, dry_run=False) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [json.loads(line)["cve"] for line in lines] == ["CVE-1", "CVE-2"]
    assert json.loads(feeds._state_file().read_text(encoding="utf-8"))["seen"] == ["CVE-1", "CVE-2"]
    # A second run has seen both, so prints nothing.
    assert feeds.run_watch(feed_ids=["nvd"], interval_seconds=1, max_iterations=1, dry_run=False) == 0
    assert capsys.readouterr().out == ""


def test_the_state_follows_aak_home_set_after_import(tmp_path, monkeypatch) -> None:
    """Read each time, not when the module loads: AAK_HOME set later still moves it."""
    moved = tmp_path / "later"
    monkeypatch.setenv("AAK_HOME", str(moved))
    monkeypatch.delenv("AAK_NVD_CACHE")
    assert feeds._state_file() == moved / "watch-state.json"
    assert feeds._nvd_cache_path() == moved / "nvd-cache.json"


def test_dry_run_prints_without_recording(capsys, monkeypatch) -> None:
    monkeypatch.setitem(feeds.FEED_REGISTRY, "nvd", lambda f: _entries("CVE-1"))
    for _ in range(2):
        assert feeds.run_watch(feed_ids=["nvd"], interval_seconds=1, max_iterations=1, dry_run=True) == 0
        assert [json.loads(line)["cve"] for line in capsys.readouterr().out.splitlines()] == ["CVE-1"]
    assert not feeds._state_file().exists()


def test_help_lists_no_removed_feed_and_no_emit() -> None:
    from click.testing import CliRunner

    from agent_audit_kit.cli import cli

    result = CliRunner().invoke(cli, ["watch-cve", "--help"])
    assert result.exit_code == 0
    assert "Available: nvd" in result.output
    for gone in ("ox", "cert-cc", "thaicert", "ironplate", "--emit", "slack://", "Stubbed"):
        assert gone not in result.output, gone


def test_cli_emit_is_an_unknown_option(monkeypatch) -> None:
    """0.9.0 removed the hidden `--emit`: Click refuses it as a usage error (exit 2)
    before the command runs, so nothing is fetched or printed to stdout."""
    import urllib.request

    from click.testing import CliRunner

    from agent_audit_kit.cli import cli

    def _boom(*a, **k):  # pragma: no cover - must never run
        raise AssertionError("--emit reached the network")

    monkeypatch.setattr(urllib.request, "urlopen", _boom)
    result = CliRunner().invoke(cli, ["watch-cve", "--online", "--emit", "slack://x", "--max-iterations", "1"])
    assert result.exit_code == 2
    assert "No such option: --emit" in result.output
    assert not feeds._state_file().exists()


def test_no_network_call_without_online_flag(monkeypatch) -> None:
    import urllib.request

    called = {"hit": False}

    def _boom(*a, **k):  # pragma: no cover - must never run
        called["hit"] = True
        raise AssertionError("network call made without --online")

    monkeypatch.setattr(urllib.request, "urlopen", _boom)
    rc = feeds.run_watch(
        feed_ids=["nvd"], interval_seconds=1,
        max_iterations=1, dry_run=True, online=False,
    )
    assert rc == 0
    assert called["hit"] is False


def test_online_flag_reaches_the_network_layer(monkeypatch, tmp_path) -> None:
    # With online=True the nvd fetcher DOES call urlopen; stub the transport so the
    # test stays offline but proves the flag flips the behaviour and the cache is written.
    import io
    import urllib.request

    payload = FIXTURE.read_bytes()

    class _Resp(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): self.close()

    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: _Resp(payload))
    monkeypatch.setattr(feeds, "_ONLINE", True)
    got = feeds._nvd_fetcher("nvd")
    assert [e["cve_id"] for e in got] == ["CVE-2026-19516", "CVE-2026-19337"]
    # cache was written by the online fetch and is readable offline afterwards
    monkeypatch.setattr(feeds, "_ONLINE", False)
    assert [e["cve_id"] for e in feeds._nvd_fetcher("nvd")] == ["CVE-2026-19516", "CVE-2026-19337"]
