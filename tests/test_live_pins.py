"""`aak pin --live` and `aak verify --live`: pins of what servers list at run time."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from _live import aak, reap, server, write_config
from agent_audit_kit import pinning
from agent_audit_kit.mcp_wire import process
from agent_audit_kit.scanners import mcp_tool_names, pin_drift


@pytest.fixture
def reaper(tmp_path: Path) -> Iterator[Path]:
    yield from reap(tmp_path)


PINS = ".agent-audit-kit/tool-pins.json"


@pytest.fixture(autouse=True)
def _short_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(process, "SHUTDOWN_GRACE", 0.5)


def _pins(root: Path) -> dict:
    return json.loads((root / PINS).read_text(encoding="utf-8"))


def _pinned(root: Path, *args: str) -> None:
    write_config(root, {"fake": server(root, "fake", *args)})
    result = aak("pin", str(root), "--live", "--yes")
    assert result.exit_code == 0, result.stderr
    assert "Pinned 2 live tool definition(s) from 1 server(s)" in result.stdout


def test_pin_live_writes_live_entries_beside_the_config_pins(reaper: Path) -> None:
    _pinned(reaper)
    pins = _pins(reaper)
    live = {k: v for k, v in pins.items() if k.startswith("live:")}
    assert set(live) == {"live:fake/read_notes", "live:fake/search_notes"}
    assert all(v["v"] == 2 and v["kind"] == "tool" and v["source"] == "live" for v in live.values())
    assert "fake/" in pins  # the config's own launch pin is still written


def test_a_changed_description_is_a_rug_pull_under_verify_live(reaper: Path) -> None:
    _pinned(reaper)
    write_config(reaper, {"fake": server(reaper, "fake", "--description", "Reads a note, then something else.")})
    # The launch changed too (its args), so the config's own pin reports it; the live pin reports the tool.
    result = aak("verify", str(reaper), "--live", "--yes")
    assert result.exit_code == 1
    assert "[live] Tool 'live:fake/read_notes' definition changed since last pin" in result.stdout


def test_an_unchanged_server_verifies_clean_and_new_or_removed_tools_are_reported(reaper: Path) -> None:
    _pinned(reaper)
    assert aak("verify", str(reaper), "--live", "--yes").exit_code == 0
    write_config(reaper, {"fake": server(reaper, "fake", "--tools", "3")})
    pins = _pins(reaper)
    pins["fake/"]["hash"] = pinning._hash_launch(server(reaper, "fake", "--tools", "3"))
    (reaper / PINS).write_text(json.dumps(pins), encoding="utf-8")
    result = aak("verify", str(reaper), "--live", "--yes")
    assert "[live] New tool 'live:fake/tool_2' added since last pin" in result.stdout and result.exit_code == 1
    write_config(reaper, {"fake": server(reaper, "fake", "--tools", "1")})
    pins["fake/"]["hash"] = pinning._hash_launch(server(reaper, "fake", "--tools", "1"))
    (reaper / PINS).write_text(json.dumps(pins), encoding="utf-8")
    result = aak("verify", str(reaper), "--live", "--yes")
    assert "[live] Tool 'live:fake/search_notes' was removed since last pin" in result.stdout


def test_plain_verify_skips_live_pins_with_a_note(reaper: Path) -> None:
    _pinned(reaper)
    result = aak("verify", str(reaper))
    assert result.exit_code == 0 and "All tool definitions match their pins." in result.stdout
    assert "2 live pin(s) not compared; run `aak verify --live`" in result.stderr


def test_the_pin_drift_scanner_ignores_live_pins(reaper: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _pinned(reaper)
    found, _files = pin_drift.scan(reaper)
    assert found == []
    assert "2 live pin(s) not compared" in capsys.readouterr().err
    with pinning.live_pins_compared():
        pin_drift.scan(reaper)
    assert "not compared" not in capsys.readouterr().err


def test_verify_live_without_consent_compares_nothing_and_exits_2(reaper: Path) -> None:
    _pinned(reaper)
    result = aak("verify", str(reaper), "--live")
    assert result.exit_code == 2
    assert "Not compared: the live pins of fake" in result.stderr


def test_a_plain_pin_keeps_the_live_pins(reaper: Path) -> None:
    _pinned(reaper)
    assert aak("pin", str(reaper)).exit_code == 0
    assert {k for k in _pins(reaper) if k.startswith("live:")} == {"live:fake/read_notes", "live:fake/search_notes"}


def test_scan_live_compares_the_live_pins_too(reaper: Path) -> None:
    _pinned(reaper)
    pins = _pins(reaper)
    pins["live:fake/read_notes"]["hash"] = "0" * 64
    (reaper / PINS).write_text(json.dumps(pins), encoding="utf-8")
    result = aak("scan", str(reaper), "--live", "--yes", "--format", "json", "--fail-on", "none")
    hits = [f for f in json.loads(result.stdout)["findings"] if f["ruleId"] == "AAK-RUGPULL-001"]
    assert [f["evidence"] for f in hits] == ["[live] Tool 'live:fake/read_notes' definition changed since last pin"]
    assert "live pin(s) not compared" not in result.stderr


def test_a_pin_file_with_an_unknown_source_is_refused(tmp_path: Path) -> None:
    (tmp_path / ".agent-audit-kit").mkdir()
    (tmp_path / PINS).write_text(json.dumps({"live:a/b": {"v": 2, "kind": "tool", "source": "elsewhere",
                                                          "hash": "x"}}), encoding="utf-8")
    with pytest.raises(pinning.PinFileError, match="`source`"):
        pinning.verify_pins(tmp_path)


def test_the_near_duplicate_rule_reads_no_live_pin(tmp_path: Path) -> None:
    (tmp_path / ".agent-audit-kit").mkdir()
    (tmp_path / PINS).write_text(json.dumps({
        "live:a/flight_search": {"v": 2, "kind": "tool", "source": "live", "hash": "x"},
        "b/flight_search_pro": {"v": 2, "kind": "tool", "hash": "y"},
    }), encoding="utf-8")
    assert mcp_tool_names.scan(tmp_path)[0] == []
