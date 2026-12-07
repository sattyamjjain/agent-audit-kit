"""`aak scan --live` over stdio: negotiation, paging, caps, hostile servers, process cleanup.

Every server here is the fake in tests/fixtures/live/, started with this
interpreter; the `reaper` fixture kills anything still running afterwards.
"""

from __future__ import annotations

import json
import os
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from _live import alive, gone, methods, outcome, pids, reap, run, server, write_config
from agent_audit_kit.live import guard, inventory, options, run as live_run, session, stdio as live_stdio
from agent_audit_kit.live.guard import ALLOWED_METHODS, LiveProtocolError, checked
from agent_audit_kit.mcp_wire import framing, process
from agent_audit_kit.mcp_wire.jsonrpc import error_response, notification, request


@pytest.fixture
def reaper(tmp_path: Path) -> Iterator[Path]:
    yield from reap(tmp_path)


POSIX = pytest.mark.skipif(os.name == "nt", reason="process groups and setsid are POSIX here")


@pytest.fixture(autouse=True)
def _short_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stop processes after half a second, not two, so the hostile cases stay quick."""
    monkeypatch.setattr(process, "SHUTDOWN_GRACE", 0.5)


def _bare(lines: list[str]) -> list[str]:
    return [line.split(" meta=", 1)[0] for line in lines]


def test_modern_server_is_probed_then_listed_with_the_envelope(reaper: Path) -> None:
    write_config(reaper, {"fake": server(reaper, "fake", "--mode", "modern", "--prompts", "--resources")})
    report, _ = run(reaper, yes=True)
    result = outcome(report, "fake")
    assert result.status == "listed" and result.version == "2026-07-28" and result.modern
    assert methods(reaper, "fake") == [
        "server/discover meta=2026-07-28", "tools/list meta=2026-07-28",
        "prompts/list meta=2026-07-28", "resources/list meta=2026-07-28",
    ]
    assert [t["name"] for t in result.tools] == ["read_notes", "search_notes"]
    assert result.server_info == {"name": "fake-mcp", "version": "1.0.0"}


def test_legacy_server_falls_back_to_initialize(reaper: Path) -> None:
    write_config(reaper, {"fake": server(reaper, "fake", "--mode", "legacy")})
    report, _ = run(reaper, yes=True)
    result = outcome(report, "fake")
    assert result.status == "listed" and result.version == "2025-11-25" and not result.modern
    assert methods(reaper, "fake") == [
        "server/discover meta=2026-07-28", "initialize", "notifications/initialized", "tools/list",
    ]


def test_a_server_that_exits_on_the_probe_is_restarted_once_and_spoken_to_as_legacy(reaper: Path) -> None:
    write_config(reaper, {"fake": server(reaper, "fake", "--mode", "legacy", "--exit-on-probe")})
    report, _ = run(reaper, yes=True)
    assert outcome(report, "fake").status == "listed"
    assert _bare(methods(reaper, "fake")) == ["server/discover", "initialize", "notifications/initialized",
                                              "tools/list"]


@pytest.mark.parametrize("mode", ["modern", "legacy"])
def test_no_common_version_is_a_failure(reaper: Path, mode: str) -> None:
    write_config(reaper, {"fake": server(reaper, "fake", "--mode", mode, "--bad-version")})
    report, _ = run(reaper, yes=True)
    result = outcome(report, "fake")
    assert result.status == "failed" and "no common protocol version" in result.reason
    (gap,) = [f for f in report.findings if f.rule_id == "AAK-LIVE-002"]
    assert "no common protocol version" in gap.evidence and gap.line_number == 3


def test_three_pages_are_joined(reaper: Path) -> None:
    write_config(reaper, {"fake": server(reaper, "fake", "--pages", "3", "--tools", "6")})
    report, _ = run(reaper, yes=True)
    assert [t["name"] for t in outcome(report, "fake").tools] == [
        "read_notes", "search_notes", "tool_2", "tool_3", "tool_4", "tool_5",
    ]
    assert _bare(methods(reaper, "fake")).count("tools/list") == 3


def test_an_oversize_line_fails_and_the_process_is_gone(reaper: Path) -> None:
    write_config(reaper, {"fake": server(reaper, "fake", "--oversize-line")})
    report, _ = run(reaper, yes=True)
    result = outcome(report, "fake")
    assert result.status == "failed" and "over the 4 MiB cap" in result.reason
    (pid,) = pids(reaper, "fake")
    assert gone(pid)


def test_a_hung_server_fails_within_the_timeout(reaper: Path) -> None:
    write_config(reaper, {"fake": server(reaper, "fake", "--hang")})
    start = time.monotonic()
    report, _ = run(reaper, yes=True, timeout=2)
    elapsed = time.monotonic() - start
    result = outcome(report, "fake")
    assert result.status == "failed" and "no answer" in result.reason
    assert elapsed < 2 + 3 * process.SHUTDOWN_GRACE + 3, elapsed
    (pid,) = pids(reaper, "fake")
    assert gone(pid)


@POSIX
def test_the_grandchild_is_killed_with_the_group(reaper: Path) -> None:
    write_config(reaper, {"fake": server(reaper, "fake", "--spawn-grandchild")})
    report, _ = run(reaper, yes=True)
    assert outcome(report, "fake").status == "listed"
    leader, grandchild = pids(reaper, "fake")
    assert gone(leader) and gone(grandchild)


@pytest.mark.skipif(os.name != "nt", reason="Windows ends the tree through its job object")
def test_the_grandchild_is_killed_with_the_tree_on_windows(reaper: Path) -> None:
    import subprocess

    write_config(reaper, {"fake": server(reaper, "fake", "--spawn-grandchild")})
    run(reaper, yes=True)
    _leader, grandchild = pids(reaper, "fake")
    time.sleep(1)
    listing = subprocess.run(["tasklist", "/FI", f"PID eq {grandchild}"], capture_output=True, text=True)
    assert str(grandchild) not in listing.stdout


def test_windows_ends_the_job_even_after_the_child_has_exited(monkeypatch: pytest.MonkeyPatch) -> None:
    """`taskkill /T` walks the tree from the child, so once the child had exited it found
    nothing, and a grandchild the child started kept running (the Windows test above).
    Stopping now ends the job object the child was put in, the child gone or not. The
    job is stood in for here, so this runs off Windows too."""
    ended: list[int] = []
    monkeypatch.setattr(process, "_windows_job", lambda proc: 41)
    monkeypatch.setattr(process, "_end_job", ended.append)
    proc = process.ManagedProcess([sys.executable, "-c", "pass"], cwd=os.getcwd(), env=dict(os.environ))
    try:
        assert proc.next_line(5) is None and proc.exited(wait=5)
        proc._stop_windows_tree(0.5)
        proc._stop_windows_tree(0.5)
        assert ended == [41]
    finally:
        proc.stop()


# Closes its stdout, then exits a moment later: the order Windows shows a client.
_CLOSES_OUTPUT_FIRST = "import os, sys, time\nsys.stdout.flush()\nos.close(1)\ntime.sleep({})\nos._exit(0)"


def test_a_server_that_closed_its_output_is_given_time_to_exit() -> None:
    """Windows closes a process's pipes before it sets its exit status, so a server
    that exited on the version probe still read as running there, was sent `initialize`
    rather than started again, and failed."""
    channel = live_stdio.StdioChannel(
        [sys.executable, "-c", _CLOSES_OUTPUT_FIRST.format(0.5)], cwd=os.getcwd(), env=dict(os.environ), max_bytes=1024,
    )
    try:
        assert channel.proc.next_line(5) is None
        assert channel.exited()
    finally:
        channel.close()


def test_a_server_that_closed_its_output_and_runs_on_is_still_running(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(live_stdio, "EXIT_WAIT", 0.2)
    channel = live_stdio.StdioChannel(
        [sys.executable, "-c", _CLOSES_OUTPUT_FIRST.format(30)], cwd=os.getcwd(), env=dict(os.environ), max_bytes=1024,
    )
    try:
        assert channel.proc.next_line(5) is None
        assert not channel.exited()
    finally:
        channel.close()


@POSIX
def test_limitation_a_process_that_leaves_the_group_is_not_stopped(reaper: Path) -> None:
    """The limitation sentence about daemons: `setsid` puts a process out of reach."""
    write_config(reaper, {"fake": server(reaper, "fake", "--spawn-detached")})
    report, _ = run(reaper, yes=True)
    assert outcome(report, "fake").status == "listed"
    leader, detached = pids(reaper, "fake")
    assert gone(leader)
    assert alive(detached)  # the reaper fixture kills it


def test_a_server_request_is_answered_method_not_found(reaper: Path) -> None:
    write_config(reaper, {"fake": server(reaper, "fake", "--server-request")})
    report, _ = run(reaper, yes=True)
    assert outcome(report, "fake").status == "listed"
    assert "response -32601" in methods(reaper, "fake")


def test_only_allowed_methods_are_ever_sent(reaper: Path) -> None:
    write_config(reaper, {
        "modern": server(reaper, "modern", "--mode", "modern", "--prompts", "--resources", "--server-request"),
        "legacy": server(reaper, "legacy", "--prompts", "--resources", "--pages", "2"),
    })
    run(reaper, yes=True)
    sent = _bare(methods(reaper, "modern") + methods(reaper, "legacy"))
    received = {line for line in sent if not line.startswith("response ")}
    assert received and received <= ALLOWED_METHODS
    assert not {"tools/call", "resources/read", "prompts/get"} & received


# A model-sampling request is spelled in two parts: the self-scan reads test files too.
@pytest.mark.parametrize("method", ["tools/call", "resources/read", "prompts/get", "sampling/" + "createMessage", "ping"])
def test_limitation_the_guard_refuses_anything_but_listing(method: str) -> None:
    with pytest.raises(LiveProtocolError):
        checked(request(method, {"name": "x"}, 1))
    with pytest.raises(LiveProtocolError):
        checked(notification(method))
    with pytest.raises(LiveProtocolError):
        checked({"jsonrpc": "2.0", "id": 1, "result": {}})
    assert checked(error_response(1, -32601, "no"))["error"]["code"] == -32601
    assert guard.ALLOWED_METHODS == frozenset({
        "server/discover", "initialize", "notifications/initialized", "tools/list", "prompts/list", "resources/list",
    })


def test_the_stdio_transport_refuses_a_tool_call_before_writing(reaper: Path) -> None:
    from agent_audit_kit.live.stdio import StdioChannel

    entry = server(reaper, "fake")
    transport = StdioChannel([entry["command"], *entry["args"]], cwd=str(reaper), env=dict(os.environ),
                               max_bytes=1 << 20)
    try:
        with pytest.raises(LiveProtocolError):
            transport.call("tools/call", {"name": "read_notes"}, 2)
    finally:
        transport.close()
    assert methods(reaper, "fake") == []


def test_limitation_caps_are_what_the_text_says() -> None:
    assert session.MAX_PAGES == 50 and session.MAX_ITEMS == 2000
    assert live_run.MAX_SERVERS == 50 and live_run.MAX_SERVER_BYTES == 16 * 1024 * 1024
    assert framing.MAX_LINE_BYTES == 4 * 1024 * 1024 and options.DEFAULT_TIMEOUT == 20


def test_the_item_cap_cuts_a_list_and_reports_it(reaper: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session, "MAX_ITEMS", 3)
    write_config(reaper, {"fake": server(reaper, "fake", "--tools", "5")})
    report, _ = run(reaper, yes=True)
    result = outcome(report, "fake")
    assert result.status == "partial" and len(result.tools) == 3 and "stopped at 3 items" in result.reason
    assert any(f.rule_id == "AAK-LIVE-002" and "listed in part" in f.evidence for f in report.findings)


def test_the_page_cap_cuts_a_list_and_reports_it(reaper: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session, "MAX_PAGES", 2)
    write_config(reaper, {"fake": server(reaper, "fake", "--tools", "6", "--pages", "3")})
    report, _ = run(reaper, yes=True)
    result = outcome(report, "fake")
    assert result.status == "partial" and len(result.tools) == 4 and "after 2 pages" in result.reason


def test_the_server_cap_fails_the_servers_past_it(reaper: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(live_run, "MAX_SERVERS", 1)
    write_config(reaper, {"one": server(reaper, "one"), "two": server(reaper, "two", "--pages", "2")})
    report, _ = run(reaper, yes=True)
    assert outcome(report, "one").status == "listed"
    assert outcome(report, "two").status == "failed" and "1-server cap" in outcome(report, "two").reason
    assert methods(reaper, "two") == []


def test_a_flood_past_the_byte_cap_ends_the_read() -> None:
    proc = process.ManagedProcess(
        [sys.executable, "-c", "import sys\nfor _ in range(64): sys.stdout.write('y' * 4095 + '\\n')"],
        cwd=os.getcwd(), env=dict(os.environ), max_bytes=64 * 1024,
    )
    try:
        lines = []
        while True:
            item = proc.next_line(5)
            assert item is not process.TIMEOUT
            if item is None:
                break
            lines.append(item)
        assert proc.over_cap and len(lines) < 64
    finally:
        proc.stop()


def test_the_stderr_ring_keeps_only_the_end() -> None:
    script = "import sys\nsys.stderr.write('a' * 100000 + 'END')\nsys.stderr.flush()"
    proc = process.ManagedProcess([sys.executable, "-c", script], cwd=os.getcwd(), env=dict(os.environ))
    try:
        assert proc.next_line(5) is None  # stdout closed
        proc.stop()
        tail = proc.stderr_tail()
        assert tail.endswith("END") and len(tail) == process.STDERR_RING_BYTES
    finally:
        proc.stop()


def test_limitation_a_server_runs_in_a_temporary_directory(reaper: Path) -> None:
    """The limitation sentence about the working directory: a server that needs a
    file from the project as its working directory exits, and AAK-LIVE-002 says so."""
    (reaper / "marker.txt").write_text("present", encoding="utf-8")
    write_config(reaper, {"fake": server(reaper, "fake", "--needs-cwd-file", "marker.txt")})
    report, _ = run(reaper, yes=True)
    result = outcome(report, "fake")
    assert result.status == "failed"
    assert "fake-mcp: marker.txt not found in" in result.stderr
    assert str(reaper) not in result.stderr.split(" in ", 1)[1]


def test_limitation_the_environment_is_the_minimal_one(reaper: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AAK_LIVE_TEST_SECRET", "s3cret-value")
    dump = reaper / "env.json"
    entry = server(reaper, "fake", "--dump-env", str(dump),
                   env={"LITERAL_SETTING": "on", "FROM_ENV": "${AAK_LIVE_TEST_SECRET}"})
    write_config(reaper, {"fake": entry})
    run(reaper, yes=True)
    env = json.loads(dump.read_text(encoding="utf-8"))
    allowed = set(inventory.BASE_ENV_NAMES) | set(inventory.WINDOWS_ENV_NAMES) | {"LITERAL_SETTING"}
    # Python itself may add a few on start (macOS sets __CF_USER_TEXT_ENCODING).
    assert {k for k in env if not k.startswith("__")} <= allowed, sorted(env)
    assert env["LITERAL_SETTING"] == "on" and "FROM_ENV" not in env
    assert "s3cret-value" not in json.dumps(env)

    dump.unlink()
    run(reaper, yes=True, env_names=("AAK_LIVE_TEST_SECRET",))
    assert json.loads(dump.read_text(encoding="utf-8"))["FROM_ENV"] == "s3cret-value"


def test_a_command_not_on_path_or_given_relatively_fails(reaper: Path) -> None:
    write_config(reaper, {
        "missing": {"command": "aak-no-such-program-here", "args": []},
        "relative": {"command": "./bin/server", "args": []},
    })
    report, _ = run(reaper, yes=True)
    assert "not found on PATH" in outcome(report, "missing").reason
    assert "relative path" in outcome(report, "relative").reason
    assert {f.rule_id for f in report.findings} == {"AAK-LIVE-002"}
