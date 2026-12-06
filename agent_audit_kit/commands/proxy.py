"""`aak proxy` and `aak kill`.

The proxy itself is `agent_audit_kit/proxy/http_proxy.py`; this module is its
command line, the pid file `~/.agent-audit-kit/proxy.pid` (JSON `{"pid",
"port"}`), and `kill`, which signals that PID only after the proxy answering
on that port says it is that PID. The old pid file held a bare number, and
`kill` sent SIGTERM to whatever process had it by then.
"""

from __future__ import annotations

import http.client
import json
import os
import signal
import sys
from pathlib import Path
from types import FrameType
from typing import TYPE_CHECKING, Any

import click

from agent_audit_kit import __version__
from agent_audit_kit.commands._common import EXIT_ERROR

if TYPE_CHECKING:
    from agent_audit_kit.proxy.http_proxy import ProxyServer

HEALTH_TIMEOUT = 2.0


def pid_file() -> Path:
    """Where a running proxy records itself."""
    return Path.home() / ".agent-audit-kit" / "proxy.pid"


def _write_pid_file(path: Path, port: int) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps({"pid": os.getpid(), "port": port}), encoding="utf-8")
    os.replace(tmp, path)


def _read_pid_file(path: Path) -> tuple[int, int] | None:
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        return int(record["pid"]), int(record["port"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _remove_own_pid_file(path: Path) -> None:
    """Remove the pid file if it still names this process (a later proxy may
    have replaced it)."""
    record = _read_pid_file(path)
    if record is not None and record[0] == os.getpid():
        path.unlink(missing_ok=True)


def proxy_health(port: int, timeout: float = HEALTH_TIMEOUT) -> dict[str, Any] | None:
    """What the proxy on 127.0.0.1:`port` says about itself, or None when
    nothing there answers as one. A direct connection: no HTTP_PROXY applies."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request("GET", "/.aak-proxy/health", headers={"Host": f"127.0.0.1:{port}"})
        response = connection.getresponse()
        if response.status != 200:
            return None
        payload = json.loads(response.read(65536))
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        connection.close()
    return payload if isinstance(payload, dict) else None


def _stop_on_sigterm(_signum: int, _frame: FrameType | None) -> None:
    raise KeyboardInterrupt


@click.command("proxy")
@click.version_option(version=__version__)
@click.option("--target", required=True, metavar="URL",
              help="The MCP server's Streamable HTTP endpoint, an http:// or https:// URL.")
@click.option("--port", default=8765, show_default=True, type=click.IntRange(0, 65535),
              help="Port to listen on, on 127.0.0.1 only; 0 picks a free one and prints it.")
@click.option("--log", "log_path", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Event log (JSONL). Default: ~/.agent-audit-kit/proxy/<UTC time>-<port>.jsonl.")
@click.option("--log-bodies", is_flag=True, default=False,
              help="Also log every message in full, argument values and results included, so the log "
                   "holds whatever secrets pass through. Off by default.")
@click.option("--no-inspect", is_flag=True, default=False,
              help="Do not check tools/list results for poisoned tool descriptions.")
@click.option("--idle-timeout", type=click.FloatRange(min=0), default=300.0, show_default=True,
              help="Seconds an upstream response may send nothing before the proxy closes it; 0 waits forever.")
def proxy_cmd(target: str, port: int, log_path: Path | None, log_bodies: bool, no_inspect: bool,
              idle_timeout: float) -> None:
    """[experimental] Log-and-inspect proxy for one Streamable HTTP MCP server (stdio: planned).
    Forwards everything unchanged; never blocks.

    Point the MCP client at the printed http://127.0.0.1:PORT/ URL instead of
    the server's. Each JSON-RPC message is logged without argument values or
    results, tools/list results are checked for poisoned tool descriptions, and
    a 2026-07-28 request whose Mcp-Method or Mcp-Name header disagrees with its
    body is logged. Requests whose Host is not this listener, or whose Origin is
    not a loopback page, are refused (DNS rebinding). Experimental until a
    second MCP client implementation passes its real-client test.
    """
    from agent_audit_kit.proxy.events import default_log_path
    from agent_audit_kit.proxy.http_proxy import ProxyConfig, ProxyServer, Target

    try:
        Target.parse(target)
    except ValueError as exc:
        raise click.BadParameter(str(exc), param_hint="--target") from None
    config = ProxyConfig(target=target, port=port, log_bodies=log_bodies, inspect=not no_inspect,
                         idle_timeout=idle_timeout or None)
    try:
        server = ProxyServer(config)
    except OSError as exc:
        click.echo(f"aak proxy: cannot listen on 127.0.0.1:{port}: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    log = log_path or default_log_path(server.port)
    try:
        server.open_log(log)
    except OSError as exc:
        server.server_close()
        click.echo(f"aak proxy: cannot open the event log {log}: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    _announce(server, log, log_bodies)
    _serve(server)


def _announce(server: ProxyServer, log: Path, log_bodies: bool) -> None:
    pid_path = pid_file()
    earlier = _read_pid_file(pid_path) if pid_path.is_file() else None
    if earlier is not None and proxy_health(earlier[1]) is not None:
        click.echo(f"NOTE: another proxy (PID {earlier[0]}, port {earlier[1]}) is running; "
                   "`aak kill` will now stop this one.", err=True)
    _write_pid_file(pid_path, server.port)
    click.echo(f"aak proxy [experimental] listening on http://127.0.0.1:{server.port}/")
    click.echo(f"  forwarding to {server.target.display}")
    click.echo(f"  event log: {log}")
    if log_bodies:
        click.echo("WARNING: --log-bodies is on: the event log holds every message in full, "
                   "secrets and tool results included.", err=True)
    click.echo("Stop with Ctrl+C or `aak kill`.")


def _serve(server: ProxyServer) -> None:
    previous = None
    try:
        previous = signal.signal(signal.SIGTERM, _stop_on_sigterm)
    except ValueError:
        pass  # not the main thread (an embedding caller); Ctrl+C still stops it
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass  # the documented way to stop it: Ctrl+C, or SIGTERM from `aak kill`
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
        server.close()
        _remove_own_pid_file(pid_file())
    click.echo("aak proxy stopped.")


@click.command("kill")
@click.version_option(version=__version__)
def kill_cmd() -> None:
    """Stop the running `aak proxy`, after it confirms it is the recorded process."""
    path = pid_file()
    if not path.is_file():
        click.echo("No running proxy found.")
        return
    record = _read_pid_file(path)
    if record is None:
        path.unlink(missing_ok=True)
        click.echo("Removed an unreadable proxy pid file (older releases wrote a bare PID); "
                   "no process was signalled.")
        return
    pid, port = record
    health = proxy_health(port)
    if health is None or health.get("pid") != pid:
        path.unlink(missing_ok=True)
        click.echo(f"No proxy answered on port {port} as PID {pid}; removed the stale pid file and "
                   "signalled nothing.")
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        path.unlink(missing_ok=True)
        click.echo(f"Proxy PID {pid} had already exited; removed its pid file.")
        return
    except OSError as exc:
        click.echo(f"Could not signal proxy PID {pid}: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    path.unlink(missing_ok=True)
    click.echo(f"Proxy (PID {pid}, port {port}) terminated.")
