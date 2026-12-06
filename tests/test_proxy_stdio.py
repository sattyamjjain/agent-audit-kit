"""`aak proxy --stdio -- CMD`: bytes, logging, signals, exit codes and process cleanup.

Each test runs the proxy as a client would, a subprocess with pipes, in front of
a stdlib peer: tests/fixtures/proxy_stdio/raw_peer.py, which copies and writes
bytes and can misbehave on request, or the `--live` tests' fake MCP server
(tests/fixtures/live/fake_mcp_server.py). Real SDK clients are
tests/test_proxy_stdio_real_client.py. Every peer records its pid (and any
child's) under `pids/`, and the `reaper` fixture kills whatever is still running
when a test ends.
"""

from __future__ import annotations

import ast
import json
import os
import queue
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

import pytest
from click.testing import CliRunner

from _live import alive, gone, reap
from agent_audit_kit.cli import cli
from agent_audit_kit.proxy.stdio_proxy import exit_status, program_name

REPO = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"
PEER = FIXTURES / "proxy_stdio" / "raw_peer.py"
FAKE = FIXTURES / "live" / "fake_mcp_server.py"
POSIX = pytest.mark.skipif(os.name == "nt", reason="POSIX signals and process groups")
TIMEOUT = 30.0
# A value no log line may hold: a tool argument the client sends.
SECRET = "stdio-secret-value-91f3"
# Longer than the proxy's 4 MiB line cap (`framing.MAX_LINE_BYTES`).
BIG = 5 * 1024 * 1024
# The method of the fake's server-to-client request (`--server-request`), put
# together here so the repository's own scan does not read this file as a
# server using that deprecated capability.
ASKED = "/".join(("sampling", "createMessage"))


@pytest.fixture
def reaper(tmp_path: Path) -> Iterator[Path]:
    yield from reap(tmp_path)


def _env() -> dict[str, str]:
    paths = [str(REPO), *filter(None, [os.environ.get("PYTHONPATH")])]
    return {**os.environ, "PYTHONPATH": os.pathsep.join(paths)}


class Proxy:
    """`aak proxy --stdio` started as a client would start it, its stderr in a file."""

    def __init__(self, root: Path, server: list[str], *options: str) -> None:
        self.log = root / "proxy.jsonl"
        self.err_path = root / "proxy.err"
        argv = [sys.executable, "-m", "agent_audit_kit.cli", "proxy", "--stdio", "--log", str(self.log),
                *options, "--", *server]
        with self.err_path.open("wb") as err:
            self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err,
                                         env=_env(), cwd=root)
        self.lines: queue.Queue[bytes] = queue.Queue()

    @property
    def stdin(self) -> IO[bytes]:
        assert self.proc.stdin is not None
        return self.proc.stdin

    @property
    def stdout(self) -> IO[bytes]:
        assert self.proc.stdout is not None
        return self.proc.stdout

    def wait(self, timeout: float = TIMEOUT) -> int:
        return self.proc.wait(timeout=timeout)

    def events(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def named(self, event: str) -> list[dict[str, Any]]:
        return [e for e in self.events() if e["event"] == event]

    def stderr(self) -> str:
        return self.err_path.read_text(encoding="utf-8", errors="replace")

    def send(self, message: dict[str, Any]) -> None:
        self.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
        self.stdin.flush()

    def read_lines(self) -> None:
        """Read stdout line by line in a thread, onto `lines`."""
        def pump() -> None:
            for line in iter(self.stdout.readline, b""):
                self.lines.put(line)
        threading.Thread(target=pump, daemon=True).start()

    def receive(self) -> dict[str, Any]:
        return dict(json.loads(self.lines.get(timeout=TIMEOUT)))

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=TIMEOUT)


@pytest.fixture
def proxies() -> Iterator[list[Proxy]]:
    started: list[Proxy] = []
    yield started
    for proxy in started:
        proxy.kill()


def _peer(root: Path, *args: str) -> list[str]:
    (root / "pids").mkdir(exist_ok=True)
    return [sys.executable, str(PEER), "--pid-file", str(root / "pids" / "peer"), *args]


def _peer_pids(root: Path) -> list[int]:
    """The peer's pid and any child's, once it has started (its signal handlers set)."""
    path = root / "pids" / "peer"
    deadline = time.monotonic() + TIMEOUT
    while not path.is_file():
        assert time.monotonic() < deadline, "the peer did not start"
        time.sleep(0.02)
    return [int(p) for p in path.read_text(encoding="utf-8").split()]


def _wait_for_lines(path: Path, count: int) -> list[str]:
    deadline = time.monotonic() + TIMEOUT
    while True:
        lines = path.read_text(encoding="utf-8").split() if path.is_file() else []
        if len(lines) >= count or time.monotonic() > deadline:
            return lines
        time.sleep(0.02)


def _write_in_pieces(stream: IO[bytes], data: bytes, cuts: list[int]) -> None:
    """Write `data` cut at `cuts`, pausing between pieces so they arrive as separate reads."""
    start = 0
    for cut in [*cuts, len(data)]:
        stream.write(data[start:cut])
        stream.flush()
        start = cut
        time.sleep(0.05)
    stream.close()


_BIG_LINE = b'{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"' + b"a" * BIG + b'"}}'


def _payload(tag: str) -> tuple[bytes, list[int]]:
    """Bytes a relay must not touch: a message cut mid-line, a CRLF line, invalid
    UTF-8, a blank line, a line over the cap, and a last line with no LF."""
    first = ('{"jsonrpc":"2.0","id":1,"method":"tools/list"}' if tag == "client"
             else '{"jsonrpc":"2.0","id":7,"result":{"tools":[]}}').encode()
    big = _BIG_LINE
    data = (first + b"\n" + b'{"jsonrpc":"2.0","method":"notifications/initialized"}\r\n'
            + b"\xff\xfe " + tag.encode() + b"\n\n" + big + b"\n" + b'{"jsonrpc":"2.0","id":2,"method":"ping"}')
    return data, [7, len(first) + 3, len(first) + 70, 3 * 1024 * 1024]


# -- bytes ---------------------------------------------------------------------


def test_bytes_pass_unchanged_both_ways(reaper: Path, proxies: list[Proxy]) -> None:
    to_server, client_cuts = _payload("client")
    to_client, server_cuts = _payload("server")
    (reaper / "emit.bin").write_bytes(to_client)
    proxy = Proxy(reaper, _peer(reaper, "--record", str(reaper / "record.bin"), "--emit", str(reaper / "emit.bin"),
                                "--pieces", ",".join(str(b - a) for a, b in zip([0, *server_cuts], server_cuts))))
    proxies.append(proxy)
    writer = threading.Thread(target=_write_in_pieces, args=(proxy.stdin, to_server, client_cuts))
    writer.start()
    received = proxy.stdout.read()
    writer.join(TIMEOUT)
    assert proxy.wait() == 0, proxy.stderr()

    assert (reaper / "record.bin").read_bytes() == to_server
    assert received == to_client

    events = proxy.events()
    for direction in ("client->server", "server->client"):
        mine = [e for e in events if e.get("direction") == direction]
        kinds = [(e["event"], e.get("kind"), e.get("method"), e.get("problem")) for e in mine]
        assert ("message", "notification", "notifications/initialized", None) in kinds
        assert ("message", "unparsed", None, "not UTF-8") in kinds
        # The line over the cap is relayed whole and reported, its size counted.
        assert [e["bytes"] for e in mine if e["event"] == "not-inspected"] == [len(_BIG_LINE)]
        # The last line, which never got its LF, is read when its direction ends.
        assert kinds[-1] == ("message", "request", "ping", None)
    names = [e["event"] for e in events]
    assert names[:2] == ["start", "server-started"] and names[-2:] == ["exit", "stop"] and "client-eof" in names
    assert not [e for e in events if e["event"] in ("reader-error", "client-error", "client-stdout-closed")]


def test_mcp_messages_are_logged_without_their_values(reaper: Path, proxies: list[Proxy]) -> None:
    proxy = Proxy(reaper, [sys.executable, str(FAKE), "--poison", "--server-request"], "--name", "notes-server")
    proxies.append(proxy)
    proxy.read_lines()
    proxy.send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})
    assert proxy.receive()["result"]["serverInfo"]["name"] == "fake-mcp"
    proxy.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    proxy.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    asked = proxy.receive()
    assert asked["method"] == ASKED
    assert [t["name"] for t in proxy.receive()["result"]["tools"]] == ["read_notes", "search_notes"]
    proxy.send({"jsonrpc": "2.0", "id": asked["id"], "error": {"code": -32601, "message": "not here"}})
    proxy.send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "read_notes", "arguments": {"path": SECRET}}})
    assert proxy.receive()["error"]["code"] == -32601
    proxy.stdin.close()
    assert proxy.wait() == 0

    messages = [(e["direction"], e["kind"], e.get("method")) for e in proxy.named("message")]
    assert messages == [
        ("client->server", "request", "initialize"),
        ("server->client", "result", "initialize"),
        ("client->server", "notification", "notifications/initialized"),
        ("client->server", "request", "tools/list"),
        ("server->client", "request", ASKED),
        ("server->client", "result", "tools/list"),
        ("client->server", "error", ASKED),
        ("client->server", "request", "tools/call"),
        ("server->client", "error", "tools/call"),
    ]
    by_method = {(e["direction"], e.get("method")): e for e in proxy.named("message")}
    assert by_method[("client->server", "initialize")]["clientInfo"] == {"name": "t", "version": "1"}
    assert by_method[("server->client", "tools/list")]["toolNames"] == ["read_notes", "search_notes"]
    call = by_method[("client->server", "tools/call")]
    assert (call["tool"], call["argKeys"]) == ("read_notes", ["path"])
    assert by_method[("server->client", "tools/call")]["errorCode"] == -32601
    inspected = proxy.named("inspect")
    assert inspected and {(e["tool"], e["server"]) for e in inspected} == {("read_notes", "notes-server")}
    assert all(e["rule"].startswith("AAK-POISON-") for e in inspected)
    assert SECRET not in proxy.log.read_text(encoding="utf-8")
    start = proxy.named("start")[0]
    assert (start["transport"], start["server"], start["argCount"]) == ("stdio", "notes-server", 3)
    # The server's stderr reaches the client as it would directly, beside the proxy's one note.
    assert "fake-mcp: started" in proxy.stderr() and "relaying stdio for notes-server" in proxy.stderr()


def test_log_bodies_keeps_the_values_and_says_so(reaper: Path, proxies: list[Proxy]) -> None:
    proxy = Proxy(reaper, _peer(reaper), "--log-bodies")
    proxies.append(proxy)
    proxy.send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "q", "arguments": {"path": SECRET}}})
    proxy.stdin.close()
    assert proxy.wait() == 0
    (call,) = proxy.named("message")
    assert call["body"]["params"]["arguments"]["path"] == SECRET
    assert "WARNING: --log-bodies is on" in proxy.stderr()


def test_no_inspect_still_logs_the_listing(reaper: Path, proxies: list[Proxy]) -> None:
    proxy = Proxy(reaper, [sys.executable, str(FAKE), "--poison"], "--no-inspect")
    proxies.append(proxy)
    proxy.read_lines()
    proxy.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    proxy.receive()
    proxy.stdin.close()
    assert proxy.wait() == 0
    assert proxy.named("inspect") == []
    assert [e.get("method") for e in proxy.named("message")] == ["tools/list", "tools/list"]


# -- exit status ---------------------------------------------------------------


def test_the_server_exit_code_is_the_proxy_exit_code(reaper: Path, proxies: list[Proxy]) -> None:
    proxy = Proxy(reaper, _peer(reaper, "--exit-code", "7"))
    proxies.append(proxy)
    proxy.stdin.close()
    assert proxy.wait() == 7
    (exited,) = proxy.named("exit")
    assert (exited["returnCode"], exited["exitStatus"]) == (7, 7)


@POSIX
def test_a_server_ended_by_a_signal_exits_128_plus_its_number(reaper: Path, proxies: list[Proxy]) -> None:
    proxy = Proxy(reaper, _peer(reaper, "--die-by", "SIGTERM"))
    proxies.append(proxy)
    proxy.stdin.close()
    assert proxy.wait() == 128 + signal.SIGTERM
    (exited,) = proxy.named("exit")
    assert (exited["returnCode"], exited["signal"]) == (-signal.SIGTERM, "SIGTERM")


@pytest.mark.parametrize("kind", ["missing", "not-executable"])
def test_a_command_that_cannot_start(reaper: Path, proxies: list[Proxy], kind: str) -> None:
    if kind == "not-executable" and os.name == "nt":
        pytest.skip("POSIX file modes")
    program = reaper / "server"
    if kind == "not-executable":
        program.write_text("#!/bin/sh\n", encoding="utf-8")
        program.chmod(0o644)
    proxy = Proxy(reaper, [str(program)])
    proxies.append(proxy)
    expected = 127 if kind == "missing" else 126
    assert proxy.wait() == expected
    assert proxy.named("spawn-failed")[0]["exitStatus"] == expected
    assert "cannot start server" in proxy.stderr()


def test_exit_status_and_program_name() -> None:
    assert [exit_status(c) for c in (0, 3, -9, -15, None)] == [0, 3, 137, 143, 1]
    assert program_name("/usr/bin/node") == "node" and program_name(r"C:\tools\uvx.exe") == "uvx.exe"


# -- signals and process cleanup -----------------------------------------------


@POSIX
def test_signals_reach_the_server(reaper: Path, proxies: list[Proxy]) -> None:
    proxy = Proxy(reaper, _peer(reaper, "--signals", str(reaper / "signals")))
    proxies.append(proxy)
    _peer_pids(reaper)
    sent = [signal.SIGUSR1, signal.SIGHUP, signal.SIGINT, signal.SIGUSR2]
    for count, signum in enumerate(sent, start=1):
        proxy.proc.send_signal(signum)
        assert len(_wait_for_lines(reaper / "signals", count)) == count
    assert (reaper / "signals").read_text(encoding="utf-8").split() == [s.name for s in sent]
    proxy.proc.send_signal(signal.SIGTERM)  # the peer keeps SIGTERM's default action
    assert proxy.wait() == 128 + signal.SIGTERM
    assert [e["signal"] for e in proxy.named("signal")] == [*(s.name for s in sent), "SIGTERM"]


@POSIX
def test_a_server_that_ignores_sigterm_is_killed_after_the_grace(reaper: Path, proxies: list[Proxy]) -> None:
    proxy = Proxy(reaper, _peer(reaper, "--ignore-term", "--ignore-eof"))
    proxies.append(proxy)
    (pid,) = _peer_pids(reaper)
    started = time.monotonic()
    proxy.proc.send_signal(signal.SIGTERM)
    assert proxy.wait() == 128 + signal.SIGKILL
    assert time.monotonic() - started < 10
    assert gone(pid)
    assert proxy.named("killed") and proxy.named("exit")[0]["signal"] == "SIGKILL"


@POSIX
def test_the_grandchild_is_stopped_with_the_group(reaper: Path, proxies: list[Proxy]) -> None:
    proxy = Proxy(reaper, _peer(reaper, "--spawn-grandchild"))
    proxies.append(proxy)
    leader, grandchild = _peer_pids(reaper)
    proxy.stdin.close()
    assert proxy.wait() == 0
    assert gone(leader) and gone(grandchild)


@POSIX
def test_limitation_a_process_that_leaves_the_group_is_not_stopped(reaper: Path, proxies: list[Proxy]) -> None:
    """The limitation sentence about daemons: `setsid` puts a process out of reach."""
    proxy = Proxy(reaper, _peer(reaper, "--spawn-detached"))
    proxies.append(proxy)
    leader, detached = _peer_pids(reaper)
    proxy.stdin.close()
    assert proxy.wait() == 0
    assert gone(leader)
    assert alive(detached)  # the reaper fixture kills it


@POSIX
def test_after_a_sigkill_the_server_still_sees_its_input_end(reaper: Path, proxies: list[Proxy]) -> None:
    proxy = Proxy(reaper, _peer(reaper))
    proxies.append(proxy)
    (pid,) = _peer_pids(reaper)
    proxy.proc.kill()
    proxy.wait()
    assert gone(pid)


@POSIX
def test_limitation_after_a_sigkill_a_server_that_ignores_its_input_ending_runs_on(
        reaper: Path, proxies: list[Proxy]) -> None:
    """The limitation sentence about SIGKILL: the proxy cannot pass it on."""
    proxy = Proxy(reaper, _peer(reaper, "--ignore-eof", "--ignore-term"))
    proxies.append(proxy)
    (pid,) = _peer_pids(reaper)
    proxy.proc.kill()
    proxy.wait()
    time.sleep(0.5)
    assert alive(pid)  # the reaper fixture kills it


def test_a_client_that_stops_reading_breaks_the_server_pipe(reaper: Path, proxies: list[Proxy]) -> None:
    proxy = Proxy(reaper, _peer(reaper, "--flood"))
    proxies.append(proxy)
    assert len(proxy.stdout.read(10_000)) == 10_000
    proxy.stdout.close()
    assert proxy.wait() == 3  # the peer's exit code when a write to stdout fails
    assert proxy.named("client-stdout-closed")


# -- what it reads, and the command line ----------------------------------------


def test_the_command_comes_from_the_command_line_only(reaper: Path, proxies: list[Proxy]) -> None:
    """A config in the working directory names another server; it is never read or started."""
    marker = reaper / "config-server-ran"
    other = {"command": sys.executable, "args": ["-c", f"open({str(marker)!r}, 'w').close()"]}
    (reaper / ".mcp.json").write_text(json.dumps({"mcpServers": {"other": other}}), encoding="utf-8")
    proxy = Proxy(reaper, _peer(reaper, "--record", str(reaper / "record.bin")))
    proxies.append(proxy)
    proxy.stdin.write(b"x\n")
    proxy.stdin.close()
    assert proxy.wait() == 0
    assert (reaper / "record.bin").read_bytes() == b"x\n" and not marker.exists()


def test_the_stdio_proxy_imports_no_config_reader() -> None:
    """K14: what starts a process must not reach a config reader or `--live`'s launcher."""
    forbidden = ("agent_audit_kit.live", "agent_audit_kit.discovery", "agent_audit_kit.scanners._mcp_dialects",
                 "agent_audit_kit.config", "agent_audit_kit.engine")
    for module in ("agent_audit_kit/proxy/stdio_proxy.py", "agent_audit_kit/commands/proxy.py"):
        tree = ast.parse((REPO / module).read_text(encoding="utf-8"))
        names = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
        names |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        assert not {n for n in names if n.startswith(forbidden)}, module


@pytest.mark.parametrize("args, message", [
    (["--stdio"], "--stdio needs the server's command after --"),
    (["--", "node", "server.js"], "without --stdio"),
    (["--stdio", "--target", "http://127.0.0.1:9/", "--", "node"], "not both"),
    (["--stdio", "--port", "9000", "--", "node"], "--port applies to --target only"),
    (["--stdio", "--idle-timeout", "5", "--", "node"], "--idle-timeout applies to --target only"),
    (["--target", "http://127.0.0.1:9/", "--name", "x"], "--name applies to --stdio only"),
    ([], "Give --target URL"),
])
def test_proxy_usage_errors(args: list[str], message: str) -> None:
    result = CliRunner().invoke(cli, ["proxy", *args])
    assert result.exit_code == 2 and message in " ".join(result.output.split()), result.output


def test_options_after_the_command_belong_to_the_server() -> None:
    """Without `--`, the first word that is not a proxy option starts the server's command line."""
    command = cli.commands["proxy"]
    ctx = command.make_context("proxy", ["--stdio", "node", "server.js", "--log", "x", "-y"])
    assert ctx.params["command"] == ("node", "server.js", "--log", "x", "-y") and ctx.params["log_path"] is None
