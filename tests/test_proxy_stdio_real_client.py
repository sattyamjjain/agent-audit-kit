"""`aak proxy --stdio` between a real MCP client and a real MCP server.

The server is the official MCP Python SDK 2.x over stdio
(tests/fixtures/proxy_stdio/sdk_server.py). Two clients drive it through the
proxy, each started the way an MCP client config starts a server, with
`aak proxy --stdio --` in front of the server's command:

- the MCP Python SDK 2.x client (`mcp`, a `[dev]` dependency on Python 3.10+),
  in both of its modes: "legacy" (`initialize`) and "auto", which speaks
  2026-07-28 (`server/discover`, per-request `_meta`);
- the MCP TypeScript SDK client (`@modelcontextprotocol/client`, pinned in
  tests/fixtures/proxy_stdio/ts_client/), the second, independent client
  implementation, where it is installed (tests/_mcp_ts_client.py says how, and
  how CI makes sure it ran rather than skipped).

Each session also runs against the server directly, and the two must see the
same things.
"""

from __future__ import annotations

import asyncio
import importlib.metadata
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

import _mcp_ts_client as ts_client
from _live import gone

SDK_ERROR: str | None
try:
    from mcp import Client
    from mcp.client.stdio import StdioServerParameters
    from mcp.client.stdio import stdio_client as sdk_stdio_transport  # a client's launcher, not a server

    SDK_ERROR = None
except Exception as exc:  # the SDK, a 2.x name, or a package it needs did not import
    SDK_ERROR = f"{type(exc).__name__}: {exc}"
    try:
        SDK_ERROR += f" (installed: mcp {importlib.metadata.version('mcp')})"
    except importlib.metadata.PackageNotFoundError:
        pass

REPO = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures" / "proxy_stdio"
SERVER = FIXTURES / "sdk_server.py"
# A value no log line may hold: the echo tool's argument, and so its result.
ARGUMENT = "stdio-roundtrip-value-7c2a"
TIMEOUT = 60.0


def _env() -> dict[str, str]:
    """This environment with this checkout first on PYTHONPATH, so the proxy the
    client starts is the code under test (an editable install may be another's)."""
    paths = [str(REPO), *filter(None, [os.environ.get("PYTHONPATH")])]
    return {**os.environ, "PYTHONPATH": os.pathsep.join(paths)}


def _command(pid_file: Path, proxied: bool) -> list[str]:
    """The server's command line, with the proxy in front of it when `proxied`.
    The proxy writes its default log, one file per proxy under the test's empty
    home: a client may start the command more than once (the TypeScript SDK
    probes the protocol era on a sibling process of its own)."""
    server = [sys.executable, str(SERVER), str(pid_file)]
    if not proxied:
        return server
    return [sys.executable, "-m", "agent_audit_kit.cli", "proxy", "--stdio", "--name", "sdk-server", "--", *server]


def _logs() -> list[tuple[list[dict[str, Any]], str]]:
    """Each proxy's events and raw text, from the default log directory."""
    found = []
    for log in sorted((Path.home() / ".agent-audit-kit" / "proxy").glob("*-stdio-*.jsonl")):
        text = log.read_text(encoding="utf-8")
        found.append(([json.loads(line) for line in text.splitlines()], text))
    return found


def _all_gone(pid_file: Path) -> bool:
    pids = [int(p) for p in pid_file.read_text(encoding="utf-8").split()]
    return bool(pids) and all(gone(pid) for pid in pids)


# -- the Python SDK client --------------------------------------------------------


class _Seen:
    """What one client session saw."""

    def __init__(self) -> None:
        self.tools: list[dict[str, Any]] = []
        self.echoed: list[str] = []
        self.echo_error = True
        self.progress: list[float] = []
        self.counted: list[str] = []


def _texts(result: Any) -> list[str]:
    return [block.text for block in result.content if getattr(block, "type", None) == "text"]


async def _session(command: list[str], mode: str, errlog: Any) -> _Seen:
    seen = _Seen()

    async def on_progress(progress: float, total: float | None, message: str | None) -> None:
        seen.progress.append(progress)

    params = StdioServerParameters(command=command[0], args=command[1:], env=_env())
    async with Client(sdk_stdio_transport(params, errlog=errlog), mode=mode) as client:
        listed = await client.list_tools()
        assert len(listed.tools) < 10
        seen.tools = [t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in listed.tools]
        called = await client.call_tool("echo", {"text": ARGUMENT})
        seen.echoed, seen.echo_error = _texts(called), bool(called.is_error)
        seen.counted = _texts(await client.call_tool("count", {}, progress_callback=on_progress))
    return seen


def _run(command: list[str], mode: str, errlog_path: Path) -> _Seen:
    with errlog_path.open("w", encoding="utf-8") as errlog:
        return asyncio.run(asyncio.wait_for(_session(command, mode, errlog), TIMEOUT))


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_python_sdk_client_through_the_stdio_proxy(tmp_path: Path, mode: str) -> None:
    if SDK_ERROR is not None:
        pytest.skip(f"MCP Python SDK 2.x is not importable here (it needs Python 3.10+): {SDK_ERROR}")
    direct = _run(_command(tmp_path / "direct.pid", False), mode, tmp_path / "direct.err")
    proxied = _run(_command(tmp_path / "proxied.pid", True), mode, tmp_path / "proxied.err")

    # The round trip is intact: everything the client saw equals what it saw directly.
    assert proxied.tools == direct.tools
    assert {t["name"] for t in proxied.tools} == {"echo", "notes", "count"}
    assert proxied.echoed == [ARGUMENT] and not proxied.echo_error
    assert proxied.counted == direct.counted == ["counted"]
    assert proxied.progress == direct.progress == [1, 2, 3]

    _check_logs(_logs(), "initialize" if mode == "legacy" else "server/discover")
    # Every server the proxies started is gone.
    assert _all_gone(tmp_path / "proxied.pid")


def _check_logs(logs: list[tuple[list[dict[str, Any]], str]], handshake: str) -> None:
    assert logs, "no proxy wrote a log"
    for one, text in logs:
        # No argument value or result content anywhere, and the session's proxy
        # logged its whole life (a probe's may be killed before it can).
        names = [e["event"] for e in one]
        assert names[:2] == ["start", "server-started"]
        if any(e.get("method") == "tools/call" for e in one):
            assert names[-2:] == ["exit", "stop"] and one[-2]["exitStatus"] == 0, one[-2:]
        assert ARGUMENT not in text
    events = [e for one, _ in logs for e in one]
    messages = [e for e in events if e["event"] == "message"]
    methods = {(e["direction"], e.get("method")) for e in messages}
    for method in (handshake, "tools/list", "tools/call"):
        assert ("client->server", method) in methods and ("server->client", method) in methods, method
    calls = [e for e in messages if e["direction"] == "client->server" and e.get("method") == "tools/call"]
    assert {(e["tool"], tuple(e.get("argKeys", ()))) for e in calls} == {("echo", ("text",)), ("count", ())}
    progress = [e for e in messages if e.get("method") == "notifications/progress"]
    assert len(progress) == 3 and {e["direction"] for e in progress} == {"server->client"}
    # The poisoned description is reported, naming its tool and the server; the clean ones are not.
    inspected = [e for e in events if e["event"] == "inspect"]
    assert any(e["rule"] == "AAK-POISON-002" and e["tool"] == "notes" for e in inspected), inspected
    assert {e["tool"] for e in inspected} == {"notes"} and {e["server"] for e in inspected} == {"sdk-server"}
    assert not [e for e in events if e["event"] in ("reader-error", "client-error", "not-inspected")]


# -- the TypeScript SDK client ------------------------------------------------------


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_typescript_sdk_client_through_the_stdio_proxy(tmp_path: Path, mode: str) -> None:
    ts_client.require(SDK_ERROR)
    direct = ts_client.run(mode, ARGUMENT, _command(tmp_path / "direct.pid", False), _env(),
                           tmp_path / "direct.err", TIMEOUT)
    proxied = ts_client.run(mode, ARGUMENT, _command(tmp_path / "proxied.pid", True), _env(),
                            tmp_path / "proxied.err", TIMEOUT)

    assert proxied == direct
    assert proxied["tools"] == ["count", "echo", "notes"]
    assert proxied["echoed"] == [ARGUMENT] and not proxied["echoError"]
    assert proxied["counted"] == ["counted"] and proxied["progress"] == [1, 2, 3]
    _check_logs(_logs(), "initialize" if mode == "legacy" else "server/discover")
    assert _all_gone(tmp_path / "proxied.pid")
