"""`aak kill` signals only a proxy that answers on its recorded port as its
recorded PID; anything else is a stale pid file, removed with no signal sent.
And `aak proxy` itself, run as a process and stopped by `aak kill`."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.commands import proxy as proxy_command
from agent_audit_kit.proxy.http_proxy import ProxyConfig, ProxyServer, start_in_thread

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture()
def signals(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, int]]:
    sent: list[tuple[int, int]] = []
    monkeypatch.setattr(proxy_command.os, "kill", lambda pid, sig: sent.append((pid, sig)))
    return sent


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _record(pid: int, port: int) -> Path:
    path = proxy_command.pid_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"pid": pid, "port": port}), encoding="utf-8")
    return path


def test_no_pid_file(signals: list[tuple[int, int]]) -> None:
    result = CliRunner().invoke(cli, ["kill"])
    assert result.exit_code == 0 and "No running proxy found." in result.output
    assert signals == []


def test_a_stale_pid_file_is_removed_and_nothing_is_signalled(signals: list[tuple[int, int]]) -> None:
    path = _record(os.getpid(), _free_port())
    result = CliRunner().invoke(cli, ["kill"])
    assert result.exit_code == 0 and "stale pid file" in result.output
    assert not path.exists() and signals == []


class _NotAProxy(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps({"pid": 1}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Quiet."""


def test_a_port_answering_as_another_pid_is_stale(signals: list[tuple[int, int]]) -> None:
    other = ThreadingHTTPServer(("127.0.0.1", 0), _NotAProxy)
    threading.Thread(target=other.serve_forever, daemon=True).start()
    try:
        path = _record(4242, other.server_address[1])
        result = CliRunner().invoke(cli, ["kill"])
    finally:
        other.shutdown()
        other.server_close()
    assert "stale pid file" in result.output and not path.exists() and signals == []


def test_an_unreadable_pid_file_is_removed(signals: list[tuple[int, int]]) -> None:
    path = proxy_command.pid_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("12345", encoding="utf-8")  # what releases before this one wrote
    result = CliRunner().invoke(cli, ["kill"])
    assert "unreadable proxy pid file" in result.output and not path.exists() and signals == []


def test_a_live_proxy_is_signalled(signals: list[tuple[int, int]]) -> None:
    proxy, _thread = start_in_thread(ProxyConfig(target="http://127.0.0.1:9/mcp", port=0))
    try:
        path = _record(os.getpid(), proxy.port)
        result = CliRunner().invoke(cli, ["kill"])
    finally:
        proxy.shutdown()
        proxy.close()
    assert result.exit_code == 0 and f"PID {os.getpid()}, port {proxy.port}" in result.output
    assert signals == [(os.getpid(), signal.SIGTERM)] and not path.exists()


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
def test_a_signal_that_lands_in_a_destructor_still_stops_the_proxy(
        signum: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Python drops an exception raised there, so a handler that raised left the proxy running."""

    class SignalsWhenFreed:
        def __del__(self) -> None:
            signal.raise_signal(signum)

    handed_over: list[int] = []

    class Server(ProxyServer):
        def process_request(self, request: Any, client_address: Any) -> None:
            super().process_request(request, client_address)
            if not handed_over:
                handed_over.append(1)
                SignalsWhenFreed()

    monkeypatch.setattr(proxy_command, "pid_file", lambda: tmp_path / "proxy.pid")
    before = signal.getsignal(signum)
    server = Server(ProxyConfig(target="http://127.0.0.1:9/mcp", port=0))
    gave_up: list[int] = []

    def give_up() -> None:
        gave_up.append(1)
        server.shutdown()

    timer = threading.Timer(10, give_up)
    timer.start()
    client = socket.create_connection(("127.0.0.1", server.port))
    try:
        proxy_command._serve(server)
    finally:
        timer.cancel()
        client.close()
    assert handed_over and not gave_up, "the signal was lost"
    assert "aak proxy stopped." in capsys.readouterr().out
    assert signal.getsignal(signum) is before


@pytest.mark.skipif(sys.platform == "win32", reason="SIGTERM ends a Windows process without running its handlers")
def test_aak_proxy_runs_until_aak_kill_stops_it(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home),
               PYTHONPATH=os.pathsep.join([str(REPO), os.environ.get("PYTHONPATH", "")]))
    log = tmp_path / "events.jsonl"
    command = [sys.executable, "-m", "agent_audit_kit.cli"]
    process = subprocess.Popen(
        command + ["proxy", "--target", "http://127.0.0.1:9/mcp", "--port", "0", "--log", str(log)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        pid_path = home / ".agent-audit-kit" / "proxy.pid"
        deadline = time.monotonic() + 30
        while not pid_path.is_file():
            assert process.poll() is None, process.communicate()
            assert time.monotonic() < deadline, "the proxy never wrote its pid file"
            time.sleep(0.05)
        record = json.loads(pid_path.read_text(encoding="utf-8"))
        assert record["pid"] == process.pid
        killed = subprocess.run(command + ["kill"], env=env, capture_output=True, text=True, timeout=30)
        assert killed.returncode == 0 and f"PID {process.pid}" in killed.stdout, killed
        out, err = process.communicate(timeout=30)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
    assert process.returncode == 0, err
    assert f"aak proxy listening on http://127.0.0.1:{record['port']}/" in out and "experimental" not in out
    assert "aak proxy stopped." in out
    assert not pid_path.exists()
    events = [json.loads(line)["event"] for line in log.read_text(encoding="utf-8").splitlines()]
    assert events[0] == "start" and events[-1] == "stop"
