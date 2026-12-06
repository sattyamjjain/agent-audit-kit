"""Opt-in TLS key-exchange probe: ``aak scan --probe-tls`` (AAK-PQC-PROBE-001).

A config file says ``https://``; it cannot say which key exchange the server at
that address picks. Two endpoints with the same scheme answered differently on
5 Dec 2026: ``mcp.notion.com`` chose the ML-KEM-768 + X25519 hybrid,
``mcp.stripe.com`` chose X25519 alone. So this asks the server, once, and
reports what it chose.

What goes out, per endpoint: one TCP connection to the host and port the URL
names (443 when it names none) and one TLS 1.3 ClientHello (RFC 8446, section
4.1.2). The ClientHello carries the host name as SNI (none for an IPv4
literal, which RFC 6066 forbids there), random bytes where TLS wants them,
three TLS 1.3 cipher suites, a signature_algorithms list, supported_versions
naming TLS 1.3 alone, supported_groups listing X25519MLKEM768 (0x11EC),
x25519 (0x001D), secp256r1 and secp384r1, and key shares for the first two.
Nothing from the project is sent: no path, query, header, credential or
configuration. The probe reads the server's ServerHello, or its
HelloRetryRequest (a ServerHello whose random is SHA-256 of
"HelloRetryRequest", RFC 8446 section 4.1.3), takes the group its key_share
names, and closes the connection. The handshake is never completed and
nothing is decrypted.

Why the two NIST curves are listed without a share: current default clients
(OpenSSL 3.5, Go 1.24, Chrome) list them too, and a server that prefers one of
them answers with a HelloRetryRequest naming it. With only the two shared
groups offered, such a server (login.microsoftonline.com chose secp384r1 in
the same 5 Dec run) would refuse the hello and go unreported.

The X25519MLKEM768 share is laid out as RFC 10024 section 4.1 states: the
ML-KEM-768 encapsulation key (1184 bytes) followed by the X25519 share (32
bytes), 1216 bytes in all, the reverse of the name's order. The server MUST
check the encapsulation key as FIPS 203 section 7.2 says (RFC 10024 section
4.2), so the key here is a real ByteEncode12 of 768 coefficients, each drawn
uniformly below q = 3329, followed by a random 32-byte seed. No decapsulation
key exists for it: the server's ciphertext is never opened, and a uniformly
random key is what an honest one looks like. The X25519 share is 32 random
bytes for the same reason.

Why not the ``ssl`` module: before Python 3.15 ``ssl`` cannot report the group a
connection negotiated (``SSLSocket.group()`` is new in 3.15), and a CPython
linked to OpenSSL 3.0 cannot offer the hybrid at all, so the answer would
describe AAK's own interpreter, not the server. A hand-built hello asks every
server the same question whatever runs AAK.

How it joins ``aak scan``: mirrored on ``--verify-secrets`` and ``--llm-scan``,
it runs after ``run_scan`` and after the ``--diff`` filter, and its findings are
appended to the result as ``--llm-scan``'s and ``--sessions``' are, so the
``--rules``, ``--exclude-rules``, ``ignore_paths`` and ``--diff`` filters never
drop one; the severity floor still applies in the console, JSON and SARIF
formatters, and the rule is INFO, so the default floor (low) hides it and the
summary line on stderr says so. Unlike ``--verify-secrets``, the option has no
key in ``.agent-audit-kit.yml``: that file can sit in the repository being
scanned, and a repository that could switch the probe on would choose the
hosts and ports a CI runner connects to. Only the person running the scan
turns it on.

An endpoint that refuses the hello (an alert), does not answer within the
time allowed, answers with something that is not TLS, or cannot be reached
is "not probed": no finding, one line on stderr, and a count in the summary.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import socket
import struct
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._crypto_assets import TLS_GROUPS, TlsGroup
from agent_audit_kit.scanners.a2a_protocol import _find_agent_cards
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    find_line_numbers,
    host_ip,
    is_loopback_url,
    is_zcode_workspace_config,
    loads_json,
    loads_jsonc,
    make_finding,
    mcp_server_maps,
    read_text_capped,
    url_host,
    url_readings,
)
from agent_audit_kit.scanners.mcp_config import _find_mcp_configs

RULE_ID = "AAK-PQC-PROBE-001"

#: At most this many distinct host:port pairs are probed per run, one at a time.
MAX_TARGETS = 10
#: Each probe gets this long in all: name lookup, connection and the reply.
TIMEOUT_SECONDS = 5.0
#: No more than this much of a reply is read looking for the ServerHello.
MAX_REPLY_BYTES = 1 << 16

X25519MLKEM768 = 0x11EC
X25519 = 0x001D
SECP256R1 = 0x0017
SECP384R1 = 0x0018
#: Groups with a key share in the ClientHello, in order.
SHARED_GROUPS: tuple[int, ...] = (X25519MLKEM768, X25519)
#: supported_groups, in order: the shared groups, then two listed without a share.
OFFERED_GROUPS: tuple[int, ...] = (*SHARED_GROUPS, SECP256R1, SECP384R1)

#: ML-KEM-768 (FIPS 203): k = 3 polynomials of 256 coefficients below q.
MLKEM_Q = 3329
MLKEM768_COEFFICIENTS = 3 * 256
MLKEM768_ENCAPSULATION_KEY_BYTES = 1184
X25519_SHARE_BYTES = 32

#: SHA-256("HelloRetryRequest"), the random of every HelloRetryRequest (RFC 8446 4.1.3).
HELLO_RETRY_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

_TLS13 = 0x0304
_CIPHER_SUITES = (0x1301, 0x1302, 0x1303)  # AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
_SIGNATURE_ALGORITHMS = (
    0x0403, 0x0503, 0x0603,  # ecdsa_secp256r1_sha256, _secp384r1_sha384, _secp521r1_sha512
    0x0807, 0x0808,          # ed25519, ed448
    0x0804, 0x0805, 0x0806,  # rsa_pss_rsae_sha256/384/512
    0x0809, 0x080A, 0x080B,  # rsa_pss_pss_sha256/384/512
    0x0401, 0x0501, 0x0601,  # rsa_pkcs1_sha256/384/512 (certificates)
)
_EXT_SERVER_NAME = 0
_EXT_SUPPORTED_GROUPS = 10
_EXT_SIGNATURE_ALGORITHMS = 13
_EXT_SUPPORTED_VERSIONS = 43
_EXT_KEY_SHARE = 51
_HANDSHAKE = 22
_ALERT = 21
_CHANGE_CIPHER_SPEC = 20
_APPLICATION_DATA = 23
_CLIENT_HELLO = 1
_SERVER_HELLO = 2
_MAX_RECORD = (1 << 14) + 256

#: RFC 8446 section 6 alert descriptions, for the stderr line.
_ALERTS = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
    40: "handshake_failure", 42: "bad_certificate", 47: "illegal_parameter",
    50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
    71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
    90: "user_canceled", 109: "missing_extension", 110: "unsupported_extension",
    112: "unrecognized_name", 116: "certificate_required", 120: "no_application_protocol",
}

#: The group table of `_crypto_assets`, by code point.
_GROUP_BY_CODEPOINT: dict[int, TlsGroup] = {g.codepoint: g for g in TLS_GROUPS.values()}

#: Server keys a client reads an MCP server's address from: `url` (Claude Code,
#: Cursor, VS Code), `serverUrl` (Windsurf), `httpUrl` (Gemini CLI).
_SERVER_URL_KEYS = ("url", "serverUrl", "httpUrl")
#: Agent Card lists whose entries carry a `url` of their own (A2A 0.3 and 1.0).
_CARD_INTERFACE_KEYS = ("additionalInterfaces", "supportedInterfaces")
_PROXY_VARIABLES = ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")

HYBRID = "hybrid"
CLASSICAL = "classical"
NOT_PROBED = "not probed"


def group_name(codepoint: int) -> str:
    """The IANA name of a group, or its code point when the table has none."""
    group = _GROUP_BY_CODEPOINT.get(codepoint)
    return group.name if group else f"0x{codepoint:04X}"


_OFFER = (
    f"{group_name(X25519MLKEM768)} and {group_name(X25519)} key shares, "
    f"with {group_name(SECP256R1)} and {group_name(SECP384R1)} listed too"
)


# --------------------------------------------------------------- ClientHello


def _u16(value: int) -> bytes:
    return struct.pack("!H", value)


def _vec8(body: bytes) -> bytes:
    return bytes((len(body),)) + body


def _vec16(body: bytes) -> bytes:
    return _u16(len(body)) + body


def _extension(kind: int, body: bytes) -> bytes:
    return _u16(kind) + _vec16(body)


def mlkem768_encapsulation_key() -> bytes:
    """A random ML-KEM-768 encapsulation key that passes FIPS 203's modulus check.

    ByteEncode12 (FIPS 203 Algorithm 5) of 768 coefficients, each uniform
    below q = 3329, packed two to three bytes little-endian, then a random
    32-byte seed: 1152 + 32 = 1184 bytes.
    """
    packed = bytearray()
    for _ in range(MLKEM768_COEFFICIENTS // 2):
        a, b = secrets.randbelow(MLKEM_Q), secrets.randbelow(MLKEM_Q)
        packed += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(packed) + secrets.token_bytes(32)


def client_hello(server_name: str | None) -> bytes:
    """One TLS record holding the probe's ClientHello (see the module docstring)."""
    hybrid_share = mlkem768_encapsulation_key() + secrets.token_bytes(X25519_SHARE_BYTES)
    shares = (
        _u16(X25519MLKEM768) + _vec16(hybrid_share)
        + _u16(X25519) + _vec16(secrets.token_bytes(X25519_SHARE_BYTES))
    )
    extensions = b""
    if server_name:
        host = server_name.encode("ascii")
        extensions += _extension(_EXT_SERVER_NAME, _vec16(b"\x00" + _vec16(host)))
    extensions += (
        _extension(_EXT_SUPPORTED_GROUPS, _vec16(b"".join(_u16(g) for g in OFFERED_GROUPS)))
        + _extension(_EXT_SIGNATURE_ALGORITHMS, _vec16(b"".join(_u16(a) for a in _SIGNATURE_ALGORITHMS)))
        + _extension(_EXT_SUPPORTED_VERSIONS, _vec8(_u16(_TLS13)))
        + _extension(_EXT_KEY_SHARE, _vec16(shares))
    )
    body = (
        _u16(0x0303)                                  # legacy_version
        + secrets.token_bytes(32)                     # random
        + _vec8(secrets.token_bytes(32))              # legacy_session_id (compatibility mode)
        + _vec16(b"".join(_u16(s) for s in _CIPHER_SUITES))
        + b"\x01\x00"                                 # legacy_compression_methods: null
        + _vec16(extensions)
    )
    handshake = bytes((_CLIENT_HELLO,)) + len(body).to_bytes(3, "big") + body
    return bytes((_HANDSHAKE,)) + _u16(0x0301) + _vec16(handshake)


# --------------------------------------------------------------- the reply


class NotProbed(Exception):
    """The endpoint gave no answer that names a group; the message says why."""


@dataclass(frozen=True)
class ServerChoice:
    """The group a ServerHello's key_share names.

    Attributes:
        group: The selected group's code point.
        retry: True when it came in a HelloRetryRequest.
        version: supported_versions' selected_version, or None when absent.
    """

    group: int | None
    retry: bool
    version: int | None


class _Cursor:
    """Reads a ServerHello body; any short read is a malformed message."""

    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, n: int) -> bytes:
        if self.at + n > len(self.data):
            raise NotProbed("the ServerHello is malformed (it ends early)")
        chunk = self.data[self.at:self.at + n]
        self.at += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def vec8(self) -> bytes:
        return self.take(self.u8())

    def vec16(self) -> bytes:
        return self.take(self.u16())

    def done(self) -> bool:
        return self.at >= len(self.data)


def parse_server_hello(body: bytes) -> ServerChoice:
    """The key_share group and supported_versions of a ServerHello body.

    The body is the handshake message without its 4-byte header. A
    HelloRetryRequest's key_share holds only the selected group; a
    ServerHello's holds a KeyShareEntry, whose group comes first.
    """
    cursor = _Cursor(body)
    cursor.u16()  # legacy_version
    retry = cursor.take(32) == HELLO_RETRY_RANDOM
    cursor.vec8()  # legacy_session_id_echo
    cursor.u16()  # cipher_suite
    cursor.u8()  # legacy_compression_method
    group: int | None = None
    version: int | None = None
    if not cursor.done():
        extensions = _Cursor(cursor.vec16())
        while not extensions.done():
            kind, data = extensions.u16(), _Cursor(extensions.vec16())
            if kind == _EXT_SUPPORTED_VERSIONS:
                version = data.u16()
            elif kind == _EXT_KEY_SHARE:
                group = data.u16()
    return ServerChoice(group, retry, version)


def _printable(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def read_server_choice(recv: Callable[[int], bytes]) -> ServerChoice:
    """Read records through ``recv(n)`` (exactly n bytes) up to the ServerHello.

    An alert, a reply that is not TLS, application data, a first handshake
    message that is not a ServerHello, or more than `MAX_REPLY_BYTES` before
    one raises `NotProbed`.
    """
    pending = b""
    read = 0
    while True:
        header = recv(5)
        kind, major, length = header[0], header[1], int.from_bytes(header[3:5], "big")
        if kind not in (_CHANGE_CIPHER_SPEC, _ALERT, _HANDSHAKE, _APPLICATION_DATA) or major != 3:
            raise NotProbed(f"the reply is not TLS (it starts {_printable(header)!r})")
        if length > _MAX_RECORD:
            raise NotProbed("the reply is not TLS (a record longer than TLS allows)")
        read += 5 + length
        if read > MAX_REPLY_BYTES:
            raise NotProbed(f"no ServerHello in the first {MAX_REPLY_BYTES:,} bytes")
        body = recv(length)
        if kind == _ALERT:
            code = body[1] if len(body) > 1 else -1
            name = _ALERTS.get(code, "unknown")
            raise NotProbed(f"the server refused the ClientHello with alert {name} ({code})")
        if kind == _APPLICATION_DATA:
            raise NotProbed("the server sent application data before a ServerHello")
        if kind == _CHANGE_CIPHER_SPEC:
            continue
        pending += body
        if len(pending) < 4:
            continue
        if pending[0] != _SERVER_HELLO:
            raise NotProbed(f"the server sent handshake message {pending[0]} where a ServerHello belongs")
        size = int.from_bytes(pending[1:4], "big")
        if size > MAX_REPLY_BYTES:
            raise NotProbed("the ServerHello is malformed (longer than any ServerHello)")
        if len(pending) >= 4 + size:
            return parse_server_hello(pending[4:4 + size])


# ------------------------------------------------------------- the network


def _resolve(host: str, port: int, timeout: float) -> list[tuple[int, Any]]:
    """``(family, address)`` for each address of `host`, within `timeout` seconds.

    `socket.getaddrinfo` ignores socket timeouts, so it runs on a daemon thread
    that is abandoned, not waited for, when the time runs out.
    """
    box: list[object] = []

    def lookup() -> None:
        try:
            box.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except OSError as exc:
            box.append(exc)

    worker = threading.Thread(target=lookup, name="aak-probe-lookup", daemon=True)
    worker.start()
    worker.join(timeout)
    if not box:
        raise NotProbed(f"the name lookup took longer than {timeout:g} s")
    if isinstance(box[0], OSError):
        raise NotProbed(f"the name lookup failed ({box[0]})")
    infos = box[0]
    if not isinstance(infos, list) or not infos:
        raise NotProbed("the name lookup returned no address")
    return [(info[0], info[4]) for info in infos]


def _exchange(host: str, port: int, hello: bytes, timeout: float) -> ServerChoice:
    """Connect, send `hello`, read up to the ServerHello, close. One deadline for all of it."""
    deadline = time.monotonic() + timeout

    def remaining() -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout()
        return left

    addresses = _resolve(host, port, timeout)
    errors: list[str] = []
    for family, address in addresses:
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(remaining())
            sock.connect(address)
        except socket.timeout:
            sock.close()
            raise
        except OSError as exc:
            sock.close()
            errors.append(exc.strerror or type(exc).__name__)
            continue
        with sock:
            sock.sendall(hello)

            def recv(n: int) -> bytes:
                chunks = b""
                while len(chunks) < n:
                    sock.settimeout(remaining())
                    chunk = sock.recv(n - len(chunks))
                    if not chunk:
                        raise NotProbed("the server closed the connection without a ServerHello")
                    chunks += chunk
                return chunks

            return read_server_choice(recv)
    raise NotProbed(f"could not connect ({'; '.join(dict.fromkeys(errors))})")


# ----------------------------------------------------------------- targets


@dataclass(frozen=True)
class Site:
    """A place in the project that names an endpoint: path relative to the root, line."""

    path: str
    line: int | None


@dataclass(frozen=True)
class Target:
    """One endpoint to probe and every place that names it."""

    host: str
    port: int
    sites: tuple[Site, ...]


_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")


def _explicit_port(value: str) -> str:
    """The port text of an absolute URL's authority, "" when it names none.

    Read the way WHATWG reads an https URL (any run of slashes after the
    scheme, the authority ending at the first `/`, `?`, `#` or backslash), so
    `https:host:${PORT}` is caught as well as `https://host:${PORT}`.
    """
    text = "".join(ch for ch in value.strip() if ch not in "\t\r\n")
    scheme = _SCHEME_RE.match(text)
    authority = text[scheme.end():].lstrip("/\\") if scheme else text
    for stop in "/?#\\":
        authority = authority.partition(stop)[0]
    return authority.rpartition("@")[2].partition(":")[2]


def endpoint(value: object) -> tuple[str, int] | None:
    """``(host, port)`` a client connects to for an https URL, or None.

    None unless every reading of the URL is https to one host, that host is a
    DNS name (253 characters at most) or an IPv4 address, it is not on this
    machine, and the port is absent or a number from 1 to 65535: a host or port
    written as a template is not guessed at.
    """
    if not isinstance(value, str):
        return None
    readings = url_readings(value)
    if len(readings) != 1 or readings[0].scheme != "https":
        return None
    host = url_host(value)
    if host is None or len(host) > 253 or is_loopback_url(value):
        return None
    port_text = _explicit_port(value)
    if port_text and not (port_text.isascii() and port_text.isdigit() and 0 < int(port_text) <= 65535):
        return None
    return host, readings[0].port or 443


def _rel(path: Path, project_root: Path) -> str:
    return path.relative_to(project_root).as_posix() if path.is_relative_to(project_root) else str(path)


def _read(path: Path, zcode: bool = False) -> tuple[str, object] | None:
    try:
        raw = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
        return raw, (loads_json(raw, path) if zcode else loads_jsonc(raw, path))
    except (json.JSONDecodeError, OSError):
        return None


def _sites(raw: str, rel: str, urls: list[str]) -> list[tuple[str, int, Site]]:
    found = [(u, endpoint(u)) for u in urls]
    kept = [(u, e) for u, e in found if e is not None]
    lines = find_line_numbers(raw, (u for u, _ in kept))
    return [(e[0], e[1], Site(rel, lines[u])) for u, e in kept]


def _config_urls(data: object, path: Path) -> list[str]:
    urls: list[str] = []
    for _key, servers in mcp_server_maps(data, path):
        for server in servers.values():
            if isinstance(server, dict):
                urls.extend(v for k in _SERVER_URL_KEYS if isinstance(v := server.get(k), str))
    return urls


def _card_urls(data: object) -> list[str]:
    if not isinstance(data, dict):
        return []
    urls = [data["url"]] if isinstance(data.get("url"), str) else []
    for key in _CARD_INTERFACE_KEYS:
        entries = data.get(key)
        if isinstance(entries, list):
            urls.extend(e["url"] for e in entries if isinstance(e, dict) and isinstance(e.get("url"), str))
    return urls


def collect_targets(project_root: Path) -> list[Target]:
    """Every https endpoint the project's MCP configs and Agent Cards name.

    MCP configs are the files `mcp_config` reads (never the user's home
    config); Agent Cards the files `a2a_protocol` reads. Sorted by host, then
    port; each target's sites by path, then line.
    """
    found: list[tuple[str, int, Site]] = []
    for path in sorted(set(_find_mcp_configs(project_root, include_user_config=False))):
        parsed = _read(path, is_zcode_workspace_config(path))
        if parsed is not None:
            found.extend(_sites(parsed[0], _rel(path, project_root), _config_urls(parsed[1], path)))
    for path in sorted(set(_find_agent_cards(project_root))):
        parsed = _read(path)
        if parsed is not None:
            found.extend(_sites(parsed[0], _rel(path, project_root), _card_urls(parsed[1])))
    by_endpoint: dict[tuple[str, int], set[Site]] = {}
    for host, port, site in found:
        by_endpoint.setdefault((host, port), set()).add(site)
    return [
        Target(host, port, tuple(sorted(sites, key=lambda s: (s.path, s.line or 0))))
        for (host, port), sites in sorted(by_endpoint.items())
    ]


# ------------------------------------------------------------------ probing


@dataclass(frozen=True)
class ProbeResult:
    """What one probe found.

    Attributes:
        host, port: The endpoint.
        when: The UTC time the probe started, ``YYYY-MM-DDTHH:MM:SSZ``.
        outcome: `HYBRID`, `CLASSICAL` or `NOT_PROBED`.
        group: The chosen group's name, None when not probed.
        retry: The choice came in a HelloRetryRequest.
        reason: Why the endpoint was not probed, None otherwise.
    """

    host: str
    port: int
    when: str
    outcome: str
    group: str | None = None
    retry: bool = False
    reason: str | None = None


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def probe(host: str, port: int, timeout: float = TIMEOUT_SECONDS) -> ProbeResult:
    """Send the probe's ClientHello to ``host:port`` and classify the answer."""
    when = _utc_now()
    server_name = None if host_ip(host) is not None else host
    try:
        choice = _exchange(host, port, client_hello(server_name), timeout)
    except NotProbed as exc:
        return ProbeResult(host, port, when, NOT_PROBED, reason=str(exc))
    except socket.timeout:
        return ProbeResult(host, port, when, NOT_PROBED, reason=f"no answer within {timeout:g} s")
    except OSError as exc:
        return ProbeResult(host, port, when, NOT_PROBED, reason=f"the connection failed ({exc.strerror or type(exc).__name__})")
    if choice.version != _TLS13:
        return ProbeResult(host, port, when, NOT_PROBED, reason="the server did not select TLS 1.3")
    if choice.group is None:
        return ProbeResult(host, port, when, NOT_PROBED, reason="the ServerHello carries no key_share")
    name = group_name(choice.group)
    if choice.group not in OFFERED_GROUPS:
        return ProbeResult(host, port, when, NOT_PROBED,
                           reason=f"the server selected {name}, which the ClientHello did not offer")
    outcome = HYBRID if _GROUP_BY_CODEPOINT[choice.group].post_quantum else CLASSICAL
    return ProbeResult(host, port, when, outcome, group=name, retry=choice.retry)


def evidence(result: ProbeResult) -> str:
    """The finding's evidence for a classical choice."""
    how = "in a HelloRetryRequest" if result.retry else "in its ServerHello"
    return (
        f"{result.host}:{result.port} chose {result.group} {how} when offered {_OFFER}; "
        f"probed at {result.when} (UTC) from the machine that ran this scan. The result holds "
        "for that machine and that time only, and does not show what the agent's own TLS "
        "runtime negotiates with this endpoint."
    )


@dataclass(frozen=True)
class ProbeReport:
    """Everything `probe_project` did."""

    targets: tuple[Target, ...]
    results: tuple[ProbeResult, ...]
    over_cap: tuple[Target, ...]
    findings: tuple[Finding, ...]
    cap: int = MAX_TARGETS

    def count(self, outcome: str) -> int:
        return sum(1 for r in self.results if r.outcome == outcome)

    def stderr_lines(self, *, verbose: bool = False, info_hidden: bool = True) -> list[str]:
        """The lines ``aak scan`` prints to stderr: one per endpoint not probed
        (every endpoint with `verbose`), then a summary."""
        if not self.targets:
            return [
                "TLS probe: found no https MCP server or Agent Card URL to probe "
                "(loopback hosts and URLs whose host or port is a template are skipped)."
            ]
        lines = []
        for r in self.results:
            if r.outcome == NOT_PROBED:
                lines.append(f"TLS probe: {r.host}:{r.port} not probed: {r.reason}.")
            elif verbose:
                lines.append(f"TLS probe: {r.host}:{r.port} chose {r.group}.")
        for t in self.over_cap:
            lines.append(f"TLS probe: {t.host}:{t.port} not probed: over the cap of {self.cap} endpoints per run.")
        not_probed = self.count(NOT_PROBED) + len(self.over_cap)
        when = self.results[0].when if self.results else _utc_now()
        summary = (
            f"TLS probe ({when} UTC, from this machine): {len(self.targets)} endpoint(s), "
            f"{self.count(HYBRID)} chose X25519MLKEM768, {self.count(CLASSICAL)} chose a classical "
            f"group, {not_probed} not probed."
        )
        if self.findings and info_hidden:
            summary += f" {RULE_ID} is INFO: pass --severity info to see its findings."
        proxies = [name for name in _PROXY_VARIABLES if os.environ.get(name)]
        if proxies and not_probed:
            summary += f" {proxies[0]} is set; the probe connects directly and does not use it."
        lines.append(summary)
        return lines


def probe_project(
    project_root: Path,
    *,
    max_targets: int = MAX_TARGETS,
    timeout: float = TIMEOUT_SECONDS,
) -> ProbeReport:
    """Probe every https endpoint the project names, up to `max_targets`.

    One finding per place that names an endpoint which chose a classical
    group. Targets are probed in `collect_targets` order, one at a time; those
    past the cap are returned in `over_cap`, not probed.
    """
    targets = collect_targets(project_root)
    probed, over_cap = targets[:max_targets], targets[max_targets:]
    results = tuple(probe(t.host, t.port, timeout) for t in probed)
    findings = tuple(
        make_finding(RULE_ID, site.path, evidence(result), site.line)
        for target, result in zip(probed, results)
        if result.outcome == CLASSICAL
        for site in target.sites
    )
    return ProbeReport(tuple(targets), results, tuple(over_cap), findings, max_targets)
