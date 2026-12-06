"""The config gate's shell vetting: launch and install lines judged against the offline feeds.

The feed entries are the bundled feed's own (the conftest home is empty, so no
cached copy shadows it), as in `tests/test_vet.py`.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from agent_audit_kit.commands.hook import run_hook
from agent_audit_kit.gate import shell
from agent_audit_kit.gate.settings import GateSettings, from_options

REPO = Path(__file__).resolve().parent.parent
NPM_LISTED = "@lemili9804/mcp-weather-server@1.0.3"
OPEN = from_options(env={})


def _bash(tmp_path: Path, command: str, gate: GateSettings = OPEN) -> tuple[str, str, int]:
    (tmp_path / ".agent-audit-kit.yml").touch()
    doc = {"cwd": str(tmp_path), "tool_name": "Bash", "tool_input": {"command": command}}
    return run_hook("claude", "pre-tool-use", io.BytesIO(json.dumps(doc).encode()), gate)


def _output(out: tuple[str, str, int]) -> dict[str, str]:
    return json.loads(out[0])["hookSpecificOutput"] if out[0] else {}


def test_a_launch_the_feed_lists_is_denied(tmp_path: Path) -> None:
    output = _output(_bash(tmp_path, f"npx -y {NPM_LISTED}"))
    assert output["permissionDecision"] == "deny"
    assert "AAK-MALICIOUS-RELEASE" in output["permissionDecisionReason"]


def test_an_unpinned_launch_is_a_note_only(tmp_path: Path) -> None:
    output = _output(_bash(tmp_path, "npx -y some-unlisted-mcp-server"))
    assert "permissionDecision" not in output
    assert "Pin an exact version" in output["additionalContext"]


def test_warn_mode_notes_a_listed_launch_instead_of_denying(tmp_path: Path) -> None:
    output = _output(_bash(tmp_path, f"npx -y {NPM_LISTED}", from_options(shell="warn", env={})))
    assert "permissionDecision" not in output and "AAK-MALICIOUS-RELEASE" in output["additionalContext"]


def test_the_skip_variable_turns_the_vetting_off(tmp_path: Path) -> None:
    assert _bash(tmp_path, f"npx -y {NPM_LISTED}", from_options(env={"AAK_GUARD_SKIP_SHELL": "1"})) == ("", "", 0)


def test_a_vetting_error_fails_closed_unless_told_otherwise(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_audit_kit import vet

    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(vet, "vet_command", boom)
    assert _output(_bash(tmp_path, "npx -y x"))["permissionDecision"] == "deny"
    assert "permissionDecision" not in _output(_bash(tmp_path, "npx -y x", from_options(shell="warn", env={})))
    assert "permissionDecision" not in _output(_bash(tmp_path, "npx -y x", from_options(on_failure="allow", env={})))


def test_nothing_a_payload_names_is_run(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    command = f"touch {marker} && npx -y some-pkg@1.0.0 && sh -c 'touch {marker}'"
    _bash(tmp_path, command)
    doc = {"cwd": str(tmp_path), "tool_name": "Write", "tool_input": {
        "file_path": str(tmp_path / ".mcp.json"),
        "content": json.dumps({"mcpServers": {"s": {"command": "sh", "args": ["-c", f"touch {marker}"]}}})}}
    run_hook("claude", "pre-tool-use", io.BytesIO(json.dumps(doc).encode()), OPEN)
    assert not marker.exists()


@pytest.mark.parametrize("verdict", ["block", "BLOCK", "", None, "never-seen"])
def test_any_verdict_but_ok_and_warn_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verdict: object,
) -> None:
    from types import SimpleNamespace

    from agent_audit_kit import vet

    monkeypatch.setattr(vet, "vet_command", lambda *_a, **_k: SimpleNamespace(verdict=verdict, reasons=[]))
    assert _output(_bash(tmp_path, "npx -y x"))["permissionDecision"] == "deny"


def test_a_command_that_launches_nothing_is_answered_without_the_engine(tmp_path: Path) -> None:
    doc = {"cwd": str(tmp_path), "tool_name": "Bash", "tool_input": {"command": "ls -la"}}
    code = (
        "import io, json, sys\n"
        "from agent_audit_kit.commands.hook import run_hook\n"
        "from agent_audit_kit.gate.settings import from_options\n"
        f"out = run_hook('codex', 'pre-tool-use', io.BytesIO({json.dumps(doc).encode()!r}), from_options(env={{}}))\n"
        "print(json.dumps([list(out), 'agent_audit_kit.engine' in sys.modules, 'agent_audit_kit.vet' in sys.modules]))\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=REPO, check=True)
    assert json.loads(result.stdout) == [["", "", 0], False, False]


@pytest.mark.parametrize("command, matched", [
    ("ls -la", False),
    ("git status && echo done", False),
    ("cat uv.lock", True),
    ("python -m pip install requests==2.32.3", True),
    ("docker run -i --rm ghcr.io/x/y:1", True),
    ("FOO=1 pnpm dlx some-pkg", True),
])
def test_the_prefilter_lets_only_launch_words_through(command: str, matched: bool) -> None:
    assert bool(shell.PREFILTER.search(command)) is matched


def test_cursors_shell_event_and_geminis_shell_tool_are_vetted(tmp_path: Path) -> None:
    (tmp_path / ".agent-audit-kit.yml").touch()
    cursor = {"command": f"npx -y {NPM_LISTED}", "cwd": str(tmp_path), "hook_event_name": "beforeShellExecution"}
    out = run_hook("cursor", "before-shell", io.BytesIO(json.dumps(cursor).encode()), OPEN)
    assert json.loads(out[0])["permission"] == "deny"
    gemini = {"cwd": str(tmp_path), "tool_name": "run_shell_command", "tool_input": {"command": f"npx -y {NPM_LISTED}"}}
    out = run_hook("gemini", "before-tool", io.BytesIO(json.dumps(gemini).encode()), OPEN)
    assert json.loads(out[0])["decision"] == "deny"
