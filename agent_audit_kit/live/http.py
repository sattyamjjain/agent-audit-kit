"""The Streamable HTTP transport of `aak scan --live`: list requests to an https server, and nothing else.

Address checks, before anything is sent: the host is resolved once
(`socket.getaddrinfo`), and the connection goes to the address that passed, so
the name cannot resolve somewhere else between the check and the connection.
Link-local, cloud metadata (`METADATA_ADDRESSES`), multicast, unspecified and
reserved addresses are never contacted; private ones (RFC 1918, CGNAT,
unique-local) only with `--live-allow-private`; loopback always. Cleartext
`http://` is used only to a loopback address. TLS is verified with the
platform's trust store and the URL's host name (`ssl.create_default_context`),
never turned off. No proxy is used, and no redirect is followed: a 3xx is a
failure that names its target.

What is sent: the JSON-RPC body, `Accept`, `Content-Type`, a `User-Agent`
naming AgentAuditKit, `MCP-Protocol-Version` and `Mcp-Method` as the agreed
revision asks, the session id a server set on `initialize` (up to 2025-11-25,
ended with DELETE), and of the config's `headers` only those whose every
`${NAME}` is named with `--live-env`, expanded. A header with no reference, a
literal in the config, is not sent: by default a request carries no credential
at all, and a server that answers 401 or 403 is skipped (AAK-LIVE-001).

Responses: `application/json`, or `text/event-stream` read event by event until
the answer whose id matches (`mcp_wire.streamable_http.ResponseMessages`), at
most 4 MiB per response and `max_bytes` per server. A request the server sends
on the stream is answered `-32601` in a POST of its own. A server that answers
`initialize` with 400, 404 or 405 and offers the old HTTP+SSE `endpoint` event
on GET is skipped: that transport is deprecated and not enumerated.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from agent_audit_kit import __version__
from agent_audit_kit.live.guard import checked
from agent_audit_kit.live.session import Failed, HttpStatus, LiveOutcome, NoAnswer, PeerGone, Reply, Skipped
from agent_audit_kit.mcp_wire import jsonrpc
from agent_audit_kit.mcp_wire.sse import SseParser
from agent_audit_kit.mcp_wire.streamable_http import (
    MAX_BODY_BYTES, MCP_METHOD, MCP_PROTOCOL_VERSION, SESSION_HEADER, ResponseMessages,
)
from agent_audit_kit.mcp_wire.versions import PROTOCOL_VERSION_META_KEY, uses_sessions

#: Seconds allowed to resolve the host and to open the connection.
CONNECT_SECONDS = 5.0
READ_SIZE = 65536
#: How much of a GET's event stream is read to see whether it offers HTTP+SSE.
_SSE_PROBE_BYTES = 64 * 1024
_SSE_PROBE_SECONDS = 3.0
_MIB = 1024 * 1024

#: Cloud instance-metadata and host-agent addresses (AWS, GCP, Azure, Oracle and
#: DigitalOcean's 169.254.169.254, AWS's IPv6 one, ECS task metadata, Alibaba,
#: Azure's WireServer): never contacted, with or without `--live-allow-private`.
METADATA_ADDRESSES = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16", "fd00:ec2::254",
))
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")

#: Address classes `--live` never contacts.
REFUSED_CLASSES = frozenset({"metadata", "link-local", "multicast", "unspecified", "reserved"})


def address_class(address: str) -> str:
    """`loopback`, `private`, `public`, or a class in `REFUSED_CLASSES`."""
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip in METADATA_ADDRESSES:
        return "metadata"
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified or (isinstance(ip, ipaddress.IPv4Address) and ip in _THIS_NETWORK):
        return "unspecified"
    if ip.is_multicast:
        return "multicast"
    if ip.is_link_local:
        return "link-local"
    if ip.is_reserved:
        return "reserved"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT:
        return "private"
    if ip.is_private:
        return "private"
    if not ip.is_global:
        return "reserved"
    return "public"


def resolve(host: str, port: int, *, allow_private: bool, timeout: float = CONNECT_SECONDS) -> tuple[str, str]:
    """The address to connect to and its class.

    Raises:
        Skipped: every address is of a class `--live` does not contact.
        Failed: the name does not resolve in time.
    """
    box: dict[str, Any] = {}

    def lookup() -> None:
        try:
            box["infos"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            box["error"] = exc

    worker = threading.Thread(target=lookup, name="aak-live-resolve", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise Failed(f"{host} did not resolve within {timeout:.0f} s")
    if "error" in box:
        raise Failed(f"{host} does not resolve ({box['error']})")
    found = [(str(info[4][0]), address_class(str(info[4][0]))) for info in box.get("infos", [])]
    if not found:
        raise Failed(f"{host} resolves to no address")
    for address, kind in found:
        if kind in ("loopback", "public") or (kind == "private" and allow_private):
            return address, kind
    address, kind = found[0]
    if kind == "private":
        raise Skipped(f"{host} resolves to the private address {address}; pass --live-allow-private to contact it")
    raise Skipped(f"{host} resolves to the {kind} address {address}, which --live never contacts")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """An HTTP connection to the address that was checked, never a fresh lookup."""

    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._aak_address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self._aak_address, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """An HTTPS connection to the checked address, verified against the URL's host name."""

    def __init__(self, host: str, port: int, address: str, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._aak_address = address
        self._aak_context = context

    def connect(self) -> None:
        sock = socket.create_connection((self._aak_address, self.port), self.timeout)
        self.sock = self._aak_context.wrap_socket(sock, server_hostname=self.host)


def _tls_context() -> ssl.SSLContext:
    """The platform's trust store and host-name checks, and nothing older than TLS 1.2."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class HttpTransport:
    """One https (or loopback http) MCP endpoint, checked before anything is sent.

    Raises:
        Skipped: the URL or its address is one `--live` does not contact.
        Failed: the host does not resolve.
    """

    kind = "http"

    def __init__(self, url: str, headers: Mapping[str, str], *, allow_private: bool, max_bytes: int) -> None:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https") or not parts.hostname:
            raise Skipped("its URL is not an http or https URL")
        self.host = parts.hostname
        try:
            self.port = parts.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise Skipped("its URL names no valid port") from exc
        self.scheme = scheme
        self.path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        self.address, self.address_kind = resolve(self.host, self.port, allow_private=allow_private)
        if scheme == "http" and self.address_kind != "loopback":
            raise Skipped("its URL is cleartext http:// to a non-loopback address; --live uses http:// only on loopback")
        self._config_headers = dict(headers)
        self._max_bytes = max_bytes
        self.received = 0
        self._next_id = 0
        self._version: str | None = None
        self._modern = False
        self._session: str | None = None
        self.sent_headers: list[dict[str, str]] = []  # every request's headers, for the tests

    # ---- connections ------------------------------------------------------------

    def _connection(self, timeout: float) -> http.client.HTTPConnection:
        connect = max(min(CONNECT_SECONDS, timeout), 0.1)
        if self.scheme == "https":
            return _PinnedHTTPSConnection(self.host, self.port, self.address, connect, _tls_context())
        return _PinnedHTTPConnection(self.host, self.port, self.address, connect)

    def _headers(self, method: str | None, version: str | None) -> dict[str, str]:
        headers = dict(self._config_headers)
        headers.update({
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "User-Agent": f"agent-audit-kit/{__version__} (aak scan --live)",
        })
        stated = version or self._version
        if stated:
            headers[MCP_PROTOCOL_VERSION] = stated
        if method is not None and (self._modern or method == "server/discover"):
            headers[MCP_METHOD] = method
        if self._session is not None:
            headers[SESSION_HEADER] = self._session
        return headers

    def _post(self, body: bytes, headers: dict[str, str], timeout: float,
              ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        conn = self._connection(timeout)
        self.sent_headers.append(dict(headers))
        # A server that cannot be reached, or whose certificate does not verify, has
        # failed; one that drops a request it does not know may be an earlier revision.
        try:
            conn.connect()
        except ssl.SSLError as exc:
            conn.close()
            raise Failed(f"TLS failed with {self.host}: {exc.reason or exc}") from exc
        except OSError as exc:
            conn.close()
            raise Failed(f"could not connect to {self.host} ({type(exc).__name__}: {exc})") from exc
        try:
            conn.request("POST", self.path, body=body, headers=headers)
            if conn.sock is not None:
                conn.sock.settimeout(max(timeout, 0.1))
            return conn, conn.getresponse()
        except (socket.timeout, TimeoutError) as exc:
            conn.close()
            raise NoAnswer(f"no answer within {timeout:.0f} s") from exc
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            raise PeerGone(f"the connection to {self.host} closed ({type(exc).__name__}: {exc})") from exc

    # ---- the transport ----------------------------------------------------------

    def call(self, method: str, params: dict[str, Any] | None, timeout: float) -> Reply:
        self._next_id += 1
        request_id = self._next_id
        message = checked(jsonrpc.request(method, params, request_id))
        version = None
        if method == "server/discover" and params and isinstance(params.get("_meta"), dict):
            version = str(params["_meta"].get(PROTOCOL_VERSION_META_KEY, "")) or None
        conn, response = self._post(jsonrpc.encode(message), self._headers(method, version), timeout)
        try:
            return self._answer(method, request_id, response, timeout)
        except (socket.timeout, TimeoutError) as exc:
            raise NoAnswer(f"no answer to {method} within {timeout:.0f} s") from exc
        except (OSError, http.client.HTTPException) as exc:
            raise PeerGone(f"the connection to {self.host} failed reading {method} ({type(exc).__name__})") from exc
        finally:
            conn.close()

    def _answer(self, method: str, request_id: int, response: http.client.HTTPResponse, timeout: float) -> Reply:
        status = response.status
        if 300 <= status < 400:
            target = response.getheader("Location") or "no Location header"
            raise Failed(f"{method} answered HTTP {status} redirecting to {target[:200]}; --live follows no redirect")
        if status in (401, 403):
            raise Skipped(f"{self.host} answered HTTP {status}: it requires authentication, and --live sent no "
                          "credential (name a variable its headers use with --live-env to send one)")
        if method == "initialize":
            session = response.getheader(SESSION_HEADER)
            if session:
                self._session = session[:1024]
        content_type = response.getheader("Content-Type")
        reader = ResponseMessages(content_type, MAX_BODY_BYTES)
        want = jsonrpc.id_key(request_id)
        while True:
            chunk = response.read1(READ_SIZE)
            if not chunk:
                break
            self.received += len(chunk)
            if self.received > self._max_bytes:
                raise Failed(f"the server sent more than {self._max_bytes // _MIB} MiB")
            for part in reader.feed(chunk):
                reply = self._take(part, want, timeout)
                if reply is not None:
                    return reply
        for part in reader.close():
            reply = self._take(part, want, timeout)
            if reply is not None:
                return reply
        if status >= 400:
            raise HttpStatus(status, f"{method} answered HTTP {status}")
        raise Failed(f"{method} answered HTTP {status} ({content_type or 'no Content-Type'}) with no JSON-RPC answer")

    def _take(self, part: Any, want: Any, timeout: float) -> Reply | None:
        if part.oversized:
            raise Failed(f"a response passed the {MAX_BODY_BYTES // _MIB} MiB cap")
        if part.parsed is None:
            return None
        for message in part.parsed.messages:
            if message.kind == jsonrpc.REQUEST:
                self._refuse(message.id, timeout)
            elif message.kind in (jsonrpc.RESULT, jsonrpc.ERROR) and jsonrpc.id_key(message.id) == want:
                return Reply(message.result, message.error)
        return None

    def _refuse(self, request_id: Any, timeout: float) -> None:
        """Answer a request the server sent with `-32601`, in a POST of its own."""
        refusal = checked(jsonrpc.error_response(
            request_id, jsonrpc.METHOD_NOT_FOUND, "aak scan --live answers no server request",
        ))
        try:
            conn, response = self._post(jsonrpc.encode(refusal), self._headers(None, None), min(timeout, CONNECT_SECONDS))
        except Failed:
            return
        try:
            response.read(READ_SIZE)
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()

    def notify(self, method: str, params: dict[str, Any] | None) -> None:
        message = checked(jsonrpc.notification(method, params))
        try:
            conn, response = self._post(jsonrpc.encode(message), self._headers(method, None), CONNECT_SECONDS)
        except Failed:
            return
        try:
            response.read(READ_SIZE)
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()

    def negotiated(self, version: str, modern: bool) -> None:
        self._version = version
        self._modern = modern
        if modern or not uses_sessions(version):
            self._session = None

    def exited(self) -> bool:
        return False

    def restart(self) -> bool:
        return False

    def legacy_refused(self, exc: HttpStatus) -> LiveOutcome:
        """What a 4xx to `initialize` means: an HTTP+SSE server is skipped, anything else failed."""
        if exc.status in (400, 404, 405) and self._offers_http_sse():
            return Skipped("it serves the HTTP+SSE transport (deprecated since 2025-03-26), which --live does "
                           "not enumerate")
        return Failed(f"initialize answered HTTP {exc.status}")

    def _offers_http_sse(self) -> bool:
        conn = self._connection(_SSE_PROBE_SECONDS)
        headers = {"Accept": "text/event-stream", "User-Agent": f"agent-audit-kit/{__version__} (aak scan --live)"}
        self.sent_headers.append(dict(headers))
        try:
            conn.request("GET", self.path, headers=headers)
            if conn.sock is not None:
                conn.sock.settimeout(_SSE_PROBE_SECONDS)
            response = conn.getresponse()
            if response.status != 200:
                return False
            parser = SseParser(_SSE_PROBE_BYTES)
            seen = 0
            while seen < _SSE_PROBE_BYTES:
                chunk = response.read1(READ_SIZE)
                if not chunk:
                    return False
                seen += len(chunk)
                for event in parser.feed(chunk):
                    return event.event == "endpoint"
            return False
        except (OSError, http.client.HTTPException):
            return False
        finally:
            conn.close()

    def close(self) -> None:
        """End a 2025-03-26 to 2025-11-25 session the server opened."""
        if self._session is None:
            return
        headers = self._headers(None, None)
        headers.pop("Content-Type", None)
        self.sent_headers.append(dict(headers))
        conn = self._connection(CONNECT_SECONDS)
        try:
            conn.request("DELETE", self.path, headers=headers)
            if conn.sock is not None:
                conn.sock.settimeout(CONNECT_SECONDS)
            conn.getresponse().read(READ_SIZE)
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()
            self._session = None
