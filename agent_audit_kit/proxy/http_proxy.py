"""`aak proxy`: a log-and-inspect proxy for one Streamable HTTP MCP server.

It listens on 127.0.0.1 only and sends every request, whatever path the client
used, to the one `--target` endpoint (a `/.well-known/...` path goes to the
target's origin instead, for OAuth discovery). Method, headers and body pass
unchanged, except what a proxy must change: the hop-by-hop headers are dropped,
Host names the target, and a chunked request body is forwarded with a
Content-Length. The upstream's status line, headers and body come back the same
way, the body streamed as it arrives (an SSE stream event by event, a GET stream
for as long as it stays open), so the proxy never holds a response back.

While it forwards, it reads: each JSON-RPC message in either direction becomes a
`message` line in the event log (`events.summarize`: no argument values), a
`tools/list` result is checked for poisoned tool descriptions
(`inspect.tools_list_events`), and a 2026-07-28 request whose `Mcp-Method` or
`Mcp-Name` header disagrees with its body is logged, and logged again if the
server answers it anyway. None of it can block, change or delay a message:
reading happens after a chunk is sent, and an error while reading is logged and
the forwarding goes on.

What it does refuse protects the proxy itself, never an MCP message: a Host
header that is not this listener (421) or an Origin that is not a loopback page
(403), the DNS-rebinding guard; a request body over the cap (413); more than
`max_concurrent` requests at once (503).

Not handled here: stdio servers (`stdio_proxy.py`), the deprecated HTTP+SSE
transport of 2024-11-05, WebSocket upgrades, and decoding a body compressed with
anything but gzip or deflate for inspection (it is still forwarded).
"""

from __future__ import annotations

import http.client
import itertools
import json
import os
import socket
import socketserver
import ssl
import sys
import threading
import time
import traceback
import zlib
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agent_audit_kit import __version__
from agent_audit_kit.mcp_wire.jsonrpc import ERROR, REQUEST, RESULT, Message, PendingRequests, id_key, parse_body
from agent_audit_kit.mcp_wire.streamable_http import (
    JSON,
    MAX_BODY_BYTES,
    OTHER,
    SESSION_HEADER,
    BodyError,
    BodyPart,
    ResponseMessages,
    body_kind,
    end_to_end,
    read_body,
    routing_header_problems,
)
from agent_audit_kit.proxy.events import EventLog, clip, describe, loggable_headers, session_digest, summarize
from agent_audit_kit.proxy.inspect import tools_list_events

HEALTH_PATH = "/.aak-proxy/health"
CONNECT_TIMEOUT = 10.0
CLIENT_TIMEOUT = 60.0
DEFAULT_IDLE_TIMEOUT = 300.0
MAX_CONCURRENT = 64
READ_SIZE = 65536
# After a refusal: how much of what the client is still sending is read and
# dropped, and for how long, before the connection closes (see `_linger`).
LINGER_BYTES = 1024 * 1024
LINGER_SECONDS = 1.0

C2S = "client->server"
S2C = "server->client"
# Requests a server sends a client are answered in a later POST; their methods
# are kept under the session's scope plus this suffix until then.
_SERVER_SCOPE = "|server"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_REFRAMED = frozenset({"host", "content-length", "expect"})
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})

_CHUNKED = "chunked"
_LENGTH = "length"
_CLOSE = "close"


@dataclass
class ProxyConfig:
    """How one proxy runs. `port` 0 asks the OS for a free port; `idle_timeout`
    is how long an upstream response may send nothing (None waits forever)."""

    target: str
    port: int = 8765
    log_path: Path | None = None
    log_bodies: bool = False
    inspect: bool = True
    idle_timeout: float | None = DEFAULT_IDLE_TIMEOUT
    connect_timeout: float = CONNECT_TIMEOUT
    max_body_bytes: int = MAX_BODY_BYTES
    max_concurrent: int = MAX_CONCURRENT


@dataclass(frozen=True)
class Target:
    """The upstream endpoint, parsed once."""

    scheme: str
    host: str
    port: int
    path: str
    query: str

    @classmethod
    def parse(cls, url: str) -> Target:
        """Parse `--target`; a ValueError says what is wrong with it."""
        parts = urlsplit(url.strip())
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("the target must be an http:// or https:// URL")
        if not parts.hostname:
            raise ValueError("the target URL has no host")
        if parts.username is not None or parts.password is not None:
            raise ValueError("the target URL carries credentials; have the client send them as headers, "
                             "which the proxy forwards")
        try:
            port = parts.port
        except ValueError:
            raise ValueError("the target URL's port is not a number from 0 to 65535") from None
        default = 443 if scheme == "https" else 80
        return cls(scheme, parts.hostname, port or default, parts.path or "/", parts.query)

    @property
    def host_header(self) -> str:
        """The Host header the upstream expects, also the server's name in logs."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.scheme == "https" else 80
        return host if self.port == default else f"{host}:{self.port}"

    @property
    def display(self) -> str:
        """The target as logs show it: a query string, which may hold a key, is not shown."""
        return f"{self.scheme}://{self.host_header}{self.path}" + ("?..." if self.query else "")

    def upstream_path(self, request_target: str) -> str:
        """Where a request for `request_target` goes on the upstream."""
        local = urlsplit(request_target)
        if local.path.startswith("/.well-known/"):
            return local.path + (f"?{local.query}" if local.query else "")
        return self.path + (f"?{self.query}" if self.query else "")

    def connection(self, timeout: float) -> http.client.HTTPConnection:
        """A new connection; HTTPS verifies the certificate against the default
        trust store (`SSL_CERT_FILE` points it at a private CA)."""
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=timeout,
                                               context=ssl.create_default_context())
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout)


class _ClientGone(Exception):
    """The client closed its connection while the response was being sent."""


class _UpstreamFailed(Exception):
    """The upstream could not be reached or did not answer with a status line."""


class _Decoder:
    """Undo a response's Content-Encoding for reading only (the client gets the
    bytes as sent). gzip and deflate (zlib-wrapped) are decoded, at most `cap`
    bytes; anything else, or a body that does not decode, sets `unreadable`."""

    def __init__(self, encoding: str, cap: int) -> None:
        self.unreadable: str | None = None
        self._room = cap
        self._zlib: Any = None
        if encoding in ("", "identity"):
            return
        if encoding in ("gzip", "x-gzip", "deflate"):
            self._zlib = zlib.decompressobj(zlib.MAX_WBITS | 32)
        else:
            self.unreadable = f"Content-Encoding {clip(encoding)} is not decoded for inspection"

    def decode(self, data: bytes) -> bytes | None:
        if self.unreadable is not None:
            return None
        if self._zlib is None:
            return data
        try:
            out: bytes = self._zlib.decompress(data, max(self._room, 1))
        except zlib.error as exc:
            self.unreadable = f"the compressed body did not decode ({exc})"
            return None
        self._room -= len(out)
        if self._zlib.unconsumed_tail or self._room < 0:
            self.unreadable = "the decoded body passes the size cap"
            return None
        return out


class _Exchange:
    """One request and its response: what ties their log lines together."""

    def __init__(self, server: ProxyServer, scope: str) -> None:
        self.server = server
        self.number = server.next_exchange()
        self.scope = scope
        self.requests: dict[Any, str] = {}  # id key -> method, for the client's requests in this body
        self.mismatched: dict[Any, str] = {}  # id key -> method, routing headers disagreed
        self.status = 0
        self.reading = True  # turned off for the rest of the exchange if a reader fails

    def event(self, name: str, **fields: Any) -> None:
        self.server.log_event(name, exchange=self.number, **fields)


class ProxyServer(ThreadingHTTPServer):
    """The listener: one thread per connection, state shared through here."""

    daemon_threads = True
    # Do not join handler threads on close: a GET stream can stay open for hours.
    block_on_close = False

    def __init__(self, config: ProxyConfig) -> None:
        self.config = config
        self.target = Target.parse(config.target)
        self.events: EventLog | None = None
        self.pending = PendingRequests()
        self.slots = threading.BoundedSemaphore(config.max_concurrent)
        self._numbers = itertools.count(1)
        self._numbers_lock = threading.Lock()
        self.stop_requested = False
        super().__init__(("127.0.0.1", config.port), ProxyHandler)
        if config.log_path is not None:
            self.open_log(config.log_path)

    def server_bind(self) -> None:
        # HTTPServer.server_bind resolves the address's FQDN, a reverse DNS
        # lookup that can stall for seconds; the name is always 127.0.0.1.
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.port

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    def open_log(self, path: Path) -> None:
        """Start the event log at `path` with a `start` line."""
        self.events = EventLog(path)
        self.log_event(
            "start", target=self.target.display, port=self.port, pid=os.getpid(), version=__version__,
            logBodies=self.config.log_bodies, inspect=self.config.inspect,
            idleTimeout=self.config.idle_timeout, maxBodyBytes=self.config.max_body_bytes,
        )

    def log_event(self, event: str, **fields: Any) -> None:
        if self.events is not None:
            self.events.write(event, **fields)

    def next_exchange(self) -> int:
        with self._numbers_lock:
            return next(self._numbers)

    def service_actions(self) -> None:
        """Run by `serve_forever` on every turn: end it once a signal handler asked."""
        if self.stop_requested:
            raise KeyboardInterrupt

    def close(self) -> None:
        """Stop accepting, write `stop`, close the log. Call `shutdown()` first
        when `serve_forever` runs in another thread."""
        self.log_event("stop")
        self.server_close()
        if self.events is not None:
            self.events.close()


class ProxyHandler(BaseHTTPRequestHandler):
    """Forwards one connection's requests; see the module docstring."""

    protocol_version = "HTTP/1.1"
    timeout = CLIENT_TIMEOUT
    server: ProxyServer

    def do_GET(self) -> None:  # noqa: N802 (http.server's naming)
        self._dispatch()

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch()

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._dispatch()

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch()

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch()

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch()

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        """No access log on stderr: each exchange is in the event log."""

    def handle_one_request(self) -> None:
        """A client that drops a kept-alive connection with a reset (httpx does
        when it closes its pool) made socketserver print a traceback for every
        connection; it is a `client-error` line in the event log instead."""
        try:
            super().handle_one_request()
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
            self.close_connection = True
            self.server.log_event("client-error", stage="connection", error=describe(exc))

    # ---- admission -------------------------------------------------------

    def _dispatch(self) -> None:
        started = time.monotonic()
        problem = self._admission_problem()
        if problem is not None:
            self._refuse(*problem)
            return
        if self.command == "GET" and urlsplit(self.path).path == HEALTH_PATH:
            self._health()
            return
        if not self.server.slots.acquire(blocking=False):
            self._refuse(503, f"aak proxy: more than {self.server.config.max_concurrent} requests at once")
            return
        try:
            self._forward(started)
        except Exception as exc:
            self.server.log_event("proxy-error", method=self.command, path=self._log_path(), error=describe(exc))
            raise
        finally:
            self.server.slots.release()

    def _admission_problem(self) -> tuple[int, str] | None:
        """The DNS-rebinding guard: a request must name this listener as its
        Host, and a browser page sending it must be a loopback one."""
        hosts = self.headers.get_all("Host") or []
        port = self.server.port
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}"} | ({"127.0.0.1", "localhost"} if port == 80 else set())
        if len(hosts) != 1 or hosts[0].strip().lower() not in allowed:
            return 421, "aak proxy: the Host header must be 127.0.0.1:PORT or localhost:PORT of this proxy"
        origin = self.headers.get("Origin")
        if origin is not None:
            parts = urlsplit(origin.strip())
            if parts.scheme not in ("http", "https") or (parts.hostname or "") not in _LOOPBACK_HOSTS:
                return 403, "aak proxy: requests from a non-loopback Origin are refused"
        return None

    def _log_path(self) -> str:
        return clip(urlsplit(self.path).path)

    def _refuse(self, status: int, reason: str, body_unread: bool = True) -> None:
        self.server.log_event("refused", method=self.command, path=self._log_path(), status=status, reason=reason)
        body = (reason + "\n").encode("utf-8", errors="replace")
        self.close_connection = True
        try:
            self.send_response_only(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            if body_unread:
                self._linger()
        except OSError as exc:
            self.server.log_event("client-error", stage="refusal", error=describe(exc))

    def _linger(self) -> None:
        """Read and drop what the client is still sending before closing.

        A refusal answers before the request body is read, or part way through
        it. Closing a socket with unread bytes makes Linux send a reset, and a
        reset can destroy the answer before the client reads it, so the client
        would see a dropped connection instead of the status. Writing is shut
        down first (the client sees the answer, then end of stream), then up to
        `LINGER_BYTES` are read for at most `LINGER_SECONDS`.
        """
        self.connection.shutdown(socket.SHUT_WR)
        self.connection.settimeout(LINGER_SECONDS)
        deadline = time.monotonic() + LINGER_SECONDS
        drained = 0
        try:
            while drained < LINGER_BYTES and time.monotonic() < deadline:
                data = self.connection.recv(READ_SIZE)
                if not data:
                    return
                drained += len(data)
        except socket.timeout:
            return  # the client sent nothing more within the time allowed

    def _health(self) -> None:
        payload = {"pid": os.getpid(), "port": self.server.port, "target": self.server.target.display,
                   "version": __version__}
        body = json.dumps(payload).encode("utf-8")
        self.close_connection = True
        self.send_response_only(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    # ---- one exchange ----------------------------------------------------

    def _forward(self, started: float) -> None:
        server = self.server
        try:
            body = read_body(self.rfile, self.headers, server.config.max_body_bytes)
        except BodyError as exc:
            self._refuse(exc.status, f"aak proxy: {exc}")
            return
        except OSError as exc:
            server.log_event("client-error", method=self.command, path=self._log_path(), stage="request body",
                             error=describe(exc))
            self.close_connection = True
            return
        session = self.headers.get(SESSION_HEADER)
        exchange = _Exchange(server, session_digest(session) if session else "")
        exchange.event("request", method=self.command, path=self._log_path(), bytes=len(body),
                       headers=loggable_headers(self.headers.items()))
        self._guarded(exchange, self._read_request, body, exchange)
        try:
            response, connection = self._send_upstream(body)
        except _UpstreamFailed as exc:
            exchange.event("end", outcome="upstream-error", stage="connect", error=str(exc),
                           durationMs=_ms_since(started))
            self.log_error("upstream %s: %s", server.target.display, str(exc))
            self._refuse(502, f"aak proxy: the upstream {server.target.display} did not answer: {exc}",
                         body_unread=False)
            return
        try:
            outcome, sent, error = self._relay(response, exchange)
        finally:
            connection.close()
            for key, method in exchange.requests.items():
                # Unanswered here; a resumed stream may carry the answer later.
                server.pending.add(exchange.scope, Message(REQUEST, None, id=key[1], method=method))
        fields: dict[str, Any] = {"outcome": outcome, "bytes": sent, "durationMs": _ms_since(started)}
        if error:
            fields["error"] = error
        exchange.event("end", **fields)

    def _send_upstream(self, body: bytes) -> tuple[http.client.HTTPResponse, http.client.HTTPConnection]:
        config, target = self.server.config, self.server.target
        connection = target.connection(config.connect_timeout)
        try:
            connection.connect()
            if connection.sock is not None:
                connection.sock.settimeout(config.idle_timeout or None)
            connection.putrequest(self.command, target.upstream_path(self.path), skip_host=True,
                                  skip_accept_encoding=True)
            connection.putheader("Host", target.host_header)
            for name, value in end_to_end(self.headers.items()):
                if name.lower() not in _REFRAMED:
                    connection.putheader(name, value)
            if body or self.command in _BODY_METHODS:
                connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body or None)
            return connection.getresponse(), connection
        except (OSError, http.client.HTTPException, ValueError) as exc:
            connection.close()
            raise _UpstreamFailed(describe(exc)) from exc

    def _relay(self, response: http.client.HTTPResponse, exchange: _Exchange) -> tuple[str, int, str | None]:
        """Send the upstream's response on, reading it as it passes; return how
        it ended, the body bytes sent, and the error if there was one."""
        exchange.status = response.status
        framing, headers = self._response_head(response, exchange)
        try:
            self._send_head(response.status, response.reason, headers)
        except _ClientGone as exc:
            self.close_connection = True
            return "client-disconnected", 0, str(exc)
        if framing is None:
            return "complete", 0, None
        cap = self.server.config.max_body_bytes
        reader = ResponseMessages(response.getheader("Content-Type"), cap)
        decoder = _Decoder((response.getheader("Content-Encoding") or "identity").strip().lower(), cap)
        sent = 0
        try:
            while True:
                chunk = response.read1(READ_SIZE)
                if not chunk:
                    break
                self._emit(chunk, framing)
                sent += len(chunk)
                self._guarded(exchange, self._read_response_chunk, chunk, reader, decoder, exchange)
            if framing == _CHUNKED:
                self._emit_raw(b"0\r\n\r\n")
        except _ClientGone as exc:
            self.close_connection = True
            return "client-disconnected", sent, str(exc)
        except socket.timeout:
            self.close_connection = True
            return "upstream-idle-timeout", sent, f"the upstream sent nothing for {self.server.config.idle_timeout} s"
        except (OSError, http.client.HTTPException) as exc:
            self.close_connection = True
            self.log_error("upstream %s: %s", self.server.target.display, describe(exc))
            return "upstream-error", sent, describe(exc)
        self._guarded(exchange, self._finish_reading, reader, decoder, exchange)
        if framing == _CLOSE:
            self.close_connection = True
        return "complete", sent, None

    def _response_head(self, response: http.client.HTTPResponse,
                       exchange: _Exchange) -> tuple[str | None, list[tuple[str, str]]]:
        """The headers to send and how the body is framed (None: no body)."""
        status = response.status
        session = response.getheader(SESSION_HEADER)
        content_type = response.getheader("Content-Type")
        encoding = response.getheader("Content-Encoding")
        fields: dict[str, Any] = {"status": status}
        if content_type:
            fields["contentType"] = clip(content_type)
        if session:
            fields["session"] = session_digest(session)
        if encoding:
            fields["contentEncoding"] = clip(encoding)
        exchange.event("response", **fields)
        headers = end_to_end(response.getheaders())
        if self.command == "HEAD" or status in (204, 304) or status < 200:
            return None, headers
        headers = [(n, v) for n, v in headers if n.lower() != "content-length"]
        if not response.chunked and response.length is not None:
            return _LENGTH, headers + [("Content-Length", str(response.length))]
        if self.request_version == "HTTP/1.1":
            return _CHUNKED, headers + [("Transfer-Encoding", "chunked")]
        return _CLOSE, headers + [("Connection", "close")]

    def _send_head(self, status: int, reason: str, headers: list[tuple[str, str]]) -> None:
        try:
            self.send_response_only(status, reason or None)
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
        except OSError as exc:
            raise _ClientGone(describe(exc)) from exc

    def _emit(self, data: bytes, framing: str) -> None:
        self._emit_raw(b"%X\r\n%s\r\n" % (len(data), data) if framing == _CHUNKED else data)

    def _emit_raw(self, data: bytes) -> None:
        try:
            self.wfile.write(data)
        except OSError as exc:
            raise _ClientGone(describe(exc)) from exc

    # ---- reading what passes ---------------------------------------------

    def _guarded(self, exchange: _Exchange, func: Any, *args: Any) -> None:
        """Run a reader; an exception in it is logged and printed, reading
        stops for this exchange, and forwarding goes on."""
        if not exchange.reading:
            return
        try:
            func(*args)
        except Exception as exc:
            exchange.reading = False
            exchange.event("reader-error", error=describe(exc))
            print("aak proxy: reading a message failed; it was forwarded unchanged:", file=sys.stderr)
            traceback.print_exc(file=sys.stderr)

    def _read_request(self, body: bytes, exchange: _Exchange) -> None:
        if not body:
            return
        encoding = (self.headers.get("Content-Encoding") or "identity").strip().lower()
        content_type = self.headers.get("Content-Type")
        if encoding != "identity":
            exchange.event("not-inspected", direction=C2S, reason=f"Content-Encoding {clip(encoding)}")
            return
        if content_type is not None and body_kind(content_type) != JSON:
            exchange.event("not-inspected", direction=C2S, reason=f"Content-Type {clip(content_type)}")
            return
        parsed = parse_body(body)
        if parsed.error:
            exchange.event("message", direction=C2S, kind="unparsed", problem=parsed.error, bytes=len(body))
            return
        for message in parsed.messages:
            method = None
            if message.kind in (RESULT, ERROR):
                method = self.server.pending.pop(exchange.scope + _SERVER_SCOPE, message.id)
            self._log_message(exchange, message, C2S, None if parsed.batch else len(body), method)
            key = id_key(message.id)
            if message.kind == REQUEST and key is not None and message.method is not None:
                exchange.requests[key] = message.method
            problems = routing_header_problems(self.headers, message)
            if problems:
                exchange.event("header-mismatch", id=message.id, method=message.method, problems=problems)
                if key is not None:
                    exchange.mismatched[key] = message.method or ""

    def _read_response_chunk(self, chunk: bytes, reader: ResponseMessages, decoder: _Decoder,
                             exchange: _Exchange) -> None:
        if reader.kind == OTHER:
            return
        was_readable = decoder.unreadable is None
        data = decoder.decode(chunk)
        if data is None:
            if was_readable:
                exchange.event("not-inspected", direction=S2C, reason=decoder.unreadable)
            return
        for part in reader.feed(data):
            self._read_part(part, exchange)

    def _finish_reading(self, reader: ResponseMessages, decoder: _Decoder, exchange: _Exchange) -> None:
        if decoder.unreadable is not None:
            return
        for part in reader.close():
            self._read_part(part, exchange)
        if reader.dropped:
            exchange.event("not-inspected", direction=S2C, reason="the stream ended inside an event",
                           bytes=reader.dropped)

    def _read_part(self, part: BodyPart, exchange: _Exchange) -> None:
        if part.oversized:
            exchange.event("not-inspected", direction=S2C, bytes=part.size,
                           reason=f"a message over {self.server.config.max_body_bytes} bytes")
            return
        if part.parsed is None:
            exchange.event("message", direction=S2C, kind="sse-event", event=clip(part.event), bytes=part.size)
            return
        if part.parsed.error:
            exchange.event("message", direction=S2C, kind="unparsed", problem=part.parsed.error, bytes=part.size)
            return
        for message in part.parsed.messages:
            self._read_server_message(message, exchange, None if part.parsed.batch else part.size)

    def _read_server_message(self, message: Message, exchange: _Exchange, size: int | None) -> None:
        server = self.server
        key = id_key(message.id)
        method = None
        if message.kind in (RESULT, ERROR) and key is not None:
            method = exchange.requests.pop(key, None) or server.pending.pop(exchange.scope, message.id)
        elif message.kind == REQUEST:
            server.pending.add(exchange.scope + _SERVER_SCOPE, message)
        self._log_message(exchange, message, S2C, size, method)
        if message.kind != RESULT:
            return
        result = message.result
        listed = method == "tools/list" or (method is None and isinstance(result, dict)
                                            and isinstance(result.get("tools"), list))
        if listed and server.config.inspect:
            for fields in tools_list_events(server.target.host_header, result):
                exchange.event("inspect", id=message.id, server=server.target.host_header, **fields)
        if key is not None and key in exchange.mismatched and exchange.status < 400:
            exchange.event("server-accepted-header-mismatch", id=message.id, method=exchange.mismatched.pop(key))

    def _log_message(self, exchange: _Exchange, message: Message, direction: str, size: int | None,
                     method: str | None) -> None:
        fields = summarize(message, direction, size, method)
        if self.server.config.log_bodies:
            fields["body"] = message.obj
        exchange.event("message", **fields)


def _ms_since(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


def start_in_thread(config: ProxyConfig) -> tuple[ProxyServer, threading.Thread]:
    """Start a proxy serving from a daemon thread (tests, embedding). Stop it
    with `server.shutdown()` and then `server.close()`."""
    server = ProxyServer(config)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1},
                              name=f"aak-proxy-{server.port}", daemon=True)
    thread.start()
    return server, thread
