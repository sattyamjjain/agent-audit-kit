"""`aak proxy --stdio -- CMD [ARGS...]`: a log-and-inspect proxy for one stdio MCP server.

An MCP client starts `aak proxy --stdio -- CMD ARGS` where its config would have
started `CMD ARGS`. The proxy starts that command (`mcp_wire.process.ManagedProcess`:
no shell, a process group of its own, the proxy's own environment and working
directory) and relays bytes: what arrives on the proxy's stdin goes to the
server's stdin, what the server writes to stdout goes to the proxy's stdout,
each chunk as soon as it is read and unchanged, so CRs, invalid UTF-8, lines of
any length and a last line without its LF all pass as sent. The server's stderr
is the proxy's own, so the client reads it as before. The proxy itself writes
nothing to stdout.

While it relays, it reads: a copy of each direction goes through a
`framing.LineSplitter`, each line is parsed (`jsonrpc.parse_body`) and logged as
the HTTP proxy logs a message (`events.summarize`: no argument values, result
content or error messages), a response is matched to its request's method, and
a `tools/list` result is checked for poisoned tool descriptions
(`inspect.tools_list_events`). A chunk is read just before it is passed on, as
the HTTP proxy reads a request before sending it upstream: the log then holds
each message before the other side can answer it, so a response always finds
its request's method, in either direction, and the log's order is one the
peers could have seen. That costs a JSON parse of each line the chunk
completes, and nothing else; the bytes passed on are the bytes read. An error
while reading is logged (`reader-error`) and stops reading that direction while
the relay goes on. A line over the cap is relayed whole and logged as
`not-inspected`, and only the cap is ever held to read it.

Lifetime: the proxy lives as long as the server. When the client closes the
proxy's stdin, the proxy closes the server's, which is where MCP's stdio
shutdown starts. The signals in `FORWARDED_SIGNALS` reach the server's whole
process group, as a terminal's reach a foreground job; after a SIGTERM, a server
still running `TERM_GRACE` seconds later is killed with its group, since a
client's next step is a SIGKILL that the proxy could not pass on. When the
server exits, the proxy stops whatever is left in its group
(`ManagedProcess.stop`) and exits with the server's status, 128 + N when signal
N ended it (126 or 127 when the command could not be started, as `env` exits).
When the client stops reading the proxy's stdout, the proxy closes the server's
stdout, so the server's next write fails as it would have.

The command comes only from the proxy's own command line, never from a config
file the proxy reads, so starting it asks no consent: the user typed it, or put
it into their client's config in place of the server's own command.

Limits: a proxy killed with SIGKILL passes nothing on; the server sees its stdin
close and its stdout break, and one that ignores both keeps running. A process
that left the server's group (a daemon that called `setsid`) is not stopped.
Signals are passed on only when the proxy runs in its interpreter's main thread.
There is no pid file, health endpoint or listener: `aak kill` stops the HTTP
proxy only, and a stdio proxy stops with its client.
"""

from __future__ import annotations

import contextlib
import os
import re
import signal
import sys
import threading
import time
import traceback
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import IO, Any

from agent_audit_kit import __version__
from agent_audit_kit.mcp_wire.framing import MAX_LINE_BYTES, Line, LineSplitter
from agent_audit_kit.mcp_wire.jsonrpc import ERROR, REQUEST, RESULT, Message, PendingRequests, parse_body
from agent_audit_kit.mcp_wire.process import SHUTDOWN_GRACE, TIMEOUT, ManagedProcess, ProcessGone, read_some
from agent_audit_kit.proxy.events import EventLog, clip, describe, summarize
from agent_audit_kit.proxy.inspect import tools_list_events

C2S = "client->server"
S2C = "server->client"
#: The signals passed on to the server, of those this platform has.
FORWARDED_SIGNALS: tuple[str, ...] = ("SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT", "SIGUSR1", "SIGUSR2", "SIGBREAK")
#: Seconds a server may run on after a SIGTERM passed on before its group is killed.
TERM_GRACE = 1.0
#: The exit status when the command was not found, and when it was found but could not be run.
EXIT_NOT_FOUND = 127
EXIT_CANNOT_RUN = 126

_POLL = 0.05
# Requests are remembered under the side that sent them, until the other side answers.
_CLIENT = "client"
_SERVER = "server"


def program_name(program: str) -> str:
    """The file name of a program path, `/` or `\\` separated."""
    return re.split(r"[\\/]", program)[-1] or program


def exit_status(returncode: int | None) -> int:
    """The proxy's exit status for a server's return code: the same code, or
    128 + N when signal N ended the server (a shell's convention)."""
    if returncode is None:
        return 1
    return 128 - returncode if returncode < 0 else returncode


def write_all(stream: IO[bytes], data: bytes) -> None:
    """Write all of `data` (an unbuffered stream may take part of it) and flush."""
    view = memoryview(data)
    while view:
        written = stream.write(view)
        view = view[len(view) if written is None else written:]
    stream.flush()


@dataclass
class StdioProxyConfig:
    """How one stdio proxy runs. `name` is the server's name in the log and in
    inspect findings (the program's file name when empty)."""

    argv: tuple[str, ...]
    name: str = ""
    log_bodies: bool = False
    inspect: bool = True
    max_line_bytes: int = MAX_LINE_BYTES
    term_grace: float = TERM_GRACE
    stop_grace: float = SHUTDOWN_GRACE

    @property
    def server_name(self) -> str:
        return self.name or program_name(self.argv[0])


class _Direction:
    """One direction's reading: its line splitter, and whether reading is on."""

    def __init__(self, name: str, cap: int) -> None:
        self.name = name
        self.splitter = LineSplitter(cap)
        self.reading = True


class StdioProxy:
    """Relays one stdio server's traffic and logs it; see the module docstring.

    Args:
        config: What to start and how to log it.
        cwd: The server's working directory (default: the proxy's).
        env: The server's whole environment (default: the proxy's).
    """

    def __init__(self, config: StdioProxyConfig, *, cwd: str | None = None,
                 env: Mapping[str, str] | None = None) -> None:
        if not config.argv:
            raise ValueError("no command to start")
        self.config = config
        self.events: EventLog | None = None
        self.pending = PendingRequests()
        self._cwd = cwd if cwd is not None else os.getcwd()
        self._env = dict(os.environ if env is None else env)
        self._c2s = _Direction(C2S, config.max_line_bytes)
        self._s2c = _Direction(S2C, config.max_line_bytes)
        self._process: ManagedProcess | None = None
        self._client_out: IO[bytes] | None = None
        self._received: deque[int] = deque()  # signals the main loop has not logged yet
        self._unforwarded: list[int] = []  # signals that came before the server started
        self._term_at: float | None = None

    def open_log(self, path: Path) -> None:
        """Start the event log at `path` with a `start` line."""
        self.events = EventLog(path)
        self._event(
            "start", transport="stdio", server=clip(self.config.server_name),
            command=clip(program_name(self.config.argv[0])), argCount=len(self.config.argv) - 1,
            pid=os.getpid(), version=__version__, logBodies=self.config.log_bodies,
            inspect=self.config.inspect, maxLineBytes=self.config.max_line_bytes,
        )

    def close(self) -> None:
        """Write `stop` and close the log. The stdin thread may outlive `run`
        (blocked on a client that keeps its end open); it writes nothing after this."""
        events, self.events = self.events, None
        if events is not None:
            events.write("stop")
            events.close()

    def _event(self, event: str, **fields: Any) -> None:
        if self.events is not None:
            self.events.write(event, **fields)

    # -- running ---------------------------------------------------------------

    def run(self, client_in: IO[bytes], client_out: IO[bytes]) -> int:
        """Start the server, relay until it exits, and return the status the
        proxy should exit with. Anything printed meanwhile goes to stderr, since
        stdout carries the server's messages alone."""
        previous = self._install_handlers()
        try:
            with contextlib.redirect_stdout(sys.stderr):
                return self._run(client_in, client_out)
        finally:
            for signum, handler in previous.items():
                with contextlib.suppress(OSError, ValueError, TypeError):
                    signal.signal(signum, handler)

    def _run(self, client_in: IO[bytes], client_out: IO[bytes]) -> int:
        self._client_out = client_out
        try:
            process = ManagedProcess(self.config.argv, cwd=self._cwd, env=self._env,
                                     max_line_bytes=self.config.max_line_bytes,
                                     on_stdout=self._from_server, inherit_stderr=True)
        except OSError as exc:
            status = EXIT_NOT_FOUND if isinstance(exc, FileNotFoundError) else EXIT_CANNOT_RUN
            self._event("spawn-failed", error=describe(exc), exitStatus=status)
            print(f"aak proxy: cannot start {program_name(self.config.argv[0])}: {exc}", file=sys.stderr)
            return status
        self._process = process
        self._event("server-started", serverPid=process.pid)
        while self._unforwarded:
            process.send_signal(self._unforwarded.pop(0))
        pump = threading.Thread(target=self._pump_client, args=(client_in, process),
                                name="aak-proxy-stdin", daemon=True)
        pump.start()
        stdout_ended = self._wait(process)
        process.stop(self.config.stop_grace)
        if not stdout_ended:
            stdout_ended = process.next_line(self.config.stop_grace) is None
        if stdout_ended:  # the reader thread is done with the splitter; read the line left without its LF
            self._guarded(self._s2c, self._finish, self._s2c)
        self._log_signals()
        returncode = process.poll()
        fields: dict[str, Any] = {"returnCode": returncode, "exitStatus": exit_status(returncode)}
        if returncode is not None and returncode < 0:
            fields["signal"] = _signal_name(-returncode)
        self._event("exit", **fields)
        return exit_status(returncode)

    def _wait(self, process: ManagedProcess) -> bool:
        """Until the server has exited and its stdout has ended; whether it
        ended. A server that exited while something it started holds its stdout
        open gets `stop_grace` seconds; `stop` then ends the group and so the
        stdout."""
        stdout_ended = False
        exited_at: float | None = None
        while True:
            self._log_signals()
            if stdout_ended:
                time.sleep(_POLL)
            elif process.next_line(_POLL) is not TIMEOUT:
                stdout_ended = True  # in relay mode the queue only ever ends
            self._escalate(process)
            if process.poll() is None:
                continue
            if stdout_ended:
                return True
            if exited_at is None:
                exited_at = time.monotonic()
            elif time.monotonic() - exited_at >= self.config.stop_grace:
                return False

    def _escalate(self, process: ManagedProcess) -> None:
        kill = getattr(signal, "SIGKILL", None)
        if self._term_at is None or kill is None or process.poll() is not None:
            return
        if time.monotonic() - self._term_at >= self.config.term_grace:
            self._term_at = None
            self._event("killed", reason=f"still running {self.config.term_grace:g} s after SIGTERM")
            process.send_signal(kill)

    # -- signals ---------------------------------------------------------------

    def _install_handlers(self) -> dict[int, Any]:
        if threading.current_thread() is not threading.main_thread():
            return {}
        previous: dict[int, Any] = {}
        for name in FORWARDED_SIGNALS:
            signum = getattr(signal, name, None)
            if signum is None:
                continue
            try:
                previous[signum] = signal.signal(signum, self._on_signal)
            except (OSError, ValueError, RuntimeError):
                continue
        return previous

    def _on_signal(self, signum: int, _frame: FrameType | None) -> None:
        # Runs in the main thread between bytecodes: no locks here (the event
        # log's is one), so the main loop writes the `signal` line.
        self._received.append(signum)
        if signum == signal.SIGTERM and self._term_at is None:
            self._term_at = time.monotonic()
        process = self._process
        if process is None:
            self._unforwarded.append(signum)
        else:
            process.send_signal(signum)

    def _log_signals(self) -> None:
        while self._received:
            self._event("signal", signal=_signal_name(self._received.popleft()))

    # -- the relay -------------------------------------------------------------

    def _pump_client(self, client_in: IO[bytes], process: ManagedProcess) -> None:
        """client -> server, in its own thread: each chunk is read, then sent."""
        while True:
            try:
                chunk = read_some(client_in)
            except (OSError, ValueError) as exc:
                self._event("client-error", stage="reading stdin", error=describe(exc))
                chunk = b""
            if not chunk:
                break
            self._guarded(self._c2s, self._feed, self._c2s, chunk)
            try:
                process.send(chunk)
            except ProcessGone:
                # The server closed its stdin or exited: this chunk and what is
                # still to come have no reader, as they would have had none
                # without the proxy.
                self._event("server-stdin-closed", droppedBytes=len(chunk))
                return
        self._guarded(self._c2s, self._finish, self._c2s)
        self._event("client-eof")
        process.close_stdin()

    def _from_server(self, chunk: bytes) -> None:
        """server -> client, called by the stdout reader with each chunk: read, then written."""
        out = self._client_out
        assert out is not None
        self._guarded(self._s2c, self._feed, self._s2c, chunk)
        try:
            write_all(out, chunk)
        except (OSError, ValueError) as exc:
            self._event("client-stdout-closed", error=describe(exc))
            raise OSError("the client stopped reading") from exc

    def _guarded(self, direction: _Direction, func: Callable[..., None], *args: Any) -> None:
        """Run a reader; an exception in it is logged and printed, and reading
        stops for that direction while the relay goes on."""
        if not direction.reading:
            return
        try:
            func(*args)
        except Exception as exc:
            direction.reading = False
            self._event("reader-error", direction=direction.name, error=describe(exc))
            print("aak proxy: reading a message failed; it was relayed unchanged:", file=sys.stderr)
            traceback.print_exc(file=sys.stderr)

    def _feed(self, direction: _Direction, chunk: bytes) -> None:
        for line in direction.splitter.feed(chunk):
            self._read_line(direction.name, line)

    def _finish(self, direction: _Direction) -> None:
        tail = direction.splitter.close()
        if tail is not None:
            self._read_line(direction.name, tail)

    def _read_line(self, direction: str, line: Line) -> None:
        if line.oversized:
            self._event("not-inspected", direction=direction, bytes=line.size,
                        reason=f"a line over {self.config.max_line_bytes} bytes")
            return
        if not line.data.strip():
            return
        parsed = parse_body(line.data)
        if parsed.error:
            self._event("message", direction=direction, kind="unparsed", problem=parsed.error, bytes=line.size)
            return
        for message in parsed.messages:
            self._read_message(direction, message, None if parsed.batch else line.size)

    def _read_message(self, direction: str, message: Message, size: int | None) -> None:
        # A request waits under its sender's side; a response pops the other side's.
        own, other = (_CLIENT, _SERVER) if direction == C2S else (_SERVER, _CLIENT)
        method = None
        if message.kind in (RESULT, ERROR):
            method = self.pending.pop(other, message.id)
        elif message.kind == REQUEST:
            self.pending.add(own, message)
        fields = summarize(message, direction, size, method)
        if self.config.log_bodies:
            fields["body"] = message.obj
        self._event("message", **fields)
        if direction != S2C or message.kind != RESULT or not self.config.inspect:
            return
        result = message.result
        listed = method == "tools/list" or (method is None and isinstance(result, dict)
                                            and isinstance(result.get("tools"), list))
        if listed:
            name = clip(self.config.server_name)
            for found in tools_list_events(self.config.server_name, result):
                self._event("inspect", id=message.id, server=name, **found)


def _signal_name(signum: int) -> str:
    try:
        return signal.Signals(signum).name
    except ValueError:
        return str(signum)
