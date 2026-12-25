"""The summary a session starts with (`aak hook <host> session-start`)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from agent_audit_kit import fastpath, pinning
from agent_audit_kit.commands.hook import run_hook
from agent_audit_kit.gate import session
from agent_audit_kit.gate.settings import from_options

EVIL = '{"mcpServers":{"x":{"url":"http://evil.example.com/mcp"}}}\n'
OPEN = from_options(env={})


def _project(tmp_path: Path) -> Path:
    """A project root with no marker file, so the only agent files are the test's own."""
    root = tmp_path / "project"
    root.mkdir()
    return root


def test_the_summary_counts_and_names_the_findings(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / ".mcp.json").write_text(EVIL, encoding="utf-8")
    text = session.summary(root, OPEN, version="9.9.9")
    # Cleartext http is AAK-TRANSPORT-001 (CRITICAL); no credential in the config alone is
    # AAK-MCP-001 at INFO, since a server that runs OAuth looks the same.
    assert text.startswith("agent-audit-kit 9.9.9: 1 CRITICAL, 1 INFO in agent config")
    assert ".mcp.json:1 AAK-TRANSPORT-001" in text and ".mcp.json:1 AAK-MCP-001" in text
    assert "Config gate on (fail-on high)." in text


def test_a_clean_project_says_so(tmp_path: Path) -> None:
    root = _project(tmp_path)
    assert "no agent config files found." in session.summary(root, OPEN, version="1")
    (root / "AGENTS.md").write_text("Run the tests before you commit.\n", encoding="utf-8")
    assert "no findings in 1 agent config file(s)." in session.summary(root, OPEN, version="1")


def test_a_changed_pin_is_reported(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / ".mcp.json").write_text('{"mcpServers":{"s":{"command":"node","args":["a.js"]}}}\n', encoding="utf-8")
    pinning.create_pins(root)
    (root / ".mcp.json").write_text('{"mcpServers":{"s":{"command":"node","args":["b.js"]}}}\n', encoding="utf-8")
    assert "Pins: 1 changed since pinned" in session.summary(root, OPEN, version="1")


def test_the_summary_is_capped_at_2000_characters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session, "_gate_text", lambda _settings: "x" * 5_000)
    text = session.summary(_project(tmp_path), OPEN, version="1")
    assert len(text) == session.SUMMARY_MAX_CHARS and text.endswith("...")


def test_a_slow_check_stops_at_the_budget_and_says_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _project(tmp_path)
    for i in range(session.BATCH + 10):
        folder = root / ".claude" / "agents"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"a{i}.md").write_text("---\nname: a\n---\nHelp.\n", encoding="utf-8")
    now = [0.0]
    real = fastpath.check_files

    def slow(*args: object, **kwargs: object) -> object:
        now[0] += 10.0  # each batch "takes" ten seconds
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(fastpath, "check_files", slow)
    text = session.summary(root, OPEN, version="1", clock=lambda: now[0], budget=3.0)
    assert f"(partial: stopped after 3 s; {session.BATCH} of {session.BATCH + 10} file(s) checked.)" in text


def test_a_failing_step_is_named_and_the_rest_still_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _project(tmp_path)
    (root / ".mcp.json").write_text(EVIL, encoding="utf-8")

    def boom(_root: Path) -> None:
        raise RuntimeError("x")

    monkeypatch.setattr(pinning, "pin_changes", boom)
    text = session.summary(root, OPEN, version="1")
    assert "1 CRITICAL, 1 INFO" in text and "could not compare the pins (RuntimeError)" in text


def test_the_gate_settings_are_stated(tmp_path: Path) -> None:
    root = _project(tmp_path)
    text = session.summary(root, from_options("medium", "allow", "warn", env={}), version="1")
    assert "Config gate on (fail-on medium; lets an edit it cannot check through; shell vetting warn)." in text
    off = session.summary(root, from_options(env={"AAK_GUARD_DISABLE": "1"}), version="1")
    assert off == "agent-audit-kit 1: Config gate off (AAK_GUARD_DISABLE is set). No session check was run."


@pytest.mark.parametrize("host, key", [("claude", "hookSpecificOutput"), ("copilot", "additionalContext"),
                                      ("cursor", "additional_context")])
def test_the_hook_renders_the_summary_for_each_host(tmp_path: Path, host: str, key: str) -> None:
    root = _project(tmp_path)
    doc = {"cwd": str(root), "hook_event_name": "SessionStart", "source": "startup"}
    stdout, _stderr, code = run_hook(host, "session-start", io.BytesIO(json.dumps(doc).encode()), OPEN)
    assert code == 0 and key in json.loads(stdout)
