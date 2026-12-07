"""`aak scan --probe-tls` and AAK-PQC-PROBE-001, with no live network.

Every probe here talks to a TCP server on 127.0.0.1 that this file starts, which
answers with canned bytes: a ServerHello, a HelloRetryRequest, an alert, a reply
that is not TLS, or nothing. Host names in the project files are routed to it by
replacing `pq_probe._resolve`. The ClientHello is parsed back with a reader
written here, independently of the module, down to the ML-KEM-768 encapsulation
key's coefficients.

The rule's limitations are proved here rather than under
`tests/fixtures/limitations/`: that test runs `run_scan`, and the probe never
runs there (it is not a scanner), so a fixture pair could never fire.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import threading
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit import pq_probe
from agent_audit_kit.cli import cli
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.rules.builtin import RULES

RULE = pq_probe.RULE_ID
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()


# --------------------------------------------------------------- canned replies


def _record(kind: int, payload: bytes) -> bytes:
    return bytes((kind,)) + b"\x03\x03" + struct.pack("!H", len(payload)) + payload


def _server_hello_body(group: int | None, *, retry: bool = False, version: int | None = 0x0304) -> bytes:
    extensions = b""
    if version is not None:
        extensions += struct.pack("!HHH", 43, 2, version)
    if group is not None:
        if retry:
            share = struct.pack("!H", group)
        else:
            size = {0x11EC: 1120, 0x001D: 32}.get(group, 65)
            share = struct.pack("!HH", group, size) + os.urandom(size)
        extensions += struct.pack("!HH", 51, len(share)) + share
    random = HRR_RANDOM if retry else os.urandom(32)
    return (
        b"\x03\x03" + random + b"\x20" + os.urandom(32) + b"\x13\x01" + b"\x00"
        + struct.pack("!H", len(extensions)) + extensions
    )


def _server_hello(group: int | None, **kwargs: object) -> bytes:
    body = _server_hello_body(group, **kwargs)  # type: ignore[arg-type]
    return _record(22, b"\x02" + len(body).to_bytes(3, "big") + body)


def _alert(code: int) -> bytes:
    return _record(21, bytes((2, code)))


class _Server:
    """Answers every connection on 127.0.0.1 with `reply`, or holds it silent when
    `reply` is None, and keeps what each client sent."""

    def __init__(self, reply: bytes | None) -> None:
        self.reply = reply
        self.received: list[bytes] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    header = _recv_exact(conn, 5)
                    self.received.append(header + _recv_exact(conn, int.from_bytes(header[3:5], "big")))
                    if self.reply == b"":
                        continue  # close without a word
                    if self.reply is not None:
                        conn.sendall(self.reply)
                    conn.recv(1)  # until the client closes
                except OSError:
                    pass

    def close(self) -> None:
        self.sock.close()


def _recv_exact(conn: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


@pytest.fixture
def serve():
    servers: list[_Server] = []

    def start(reply: bytes | None) -> _Server:
        servers.append(_Server(reply))
        return servers[-1]

    yield start
    for server in servers:
        server.close()


def _route_to(monkeypatch: pytest.MonkeyPatch, port: int) -> list[str]:
    """Send every probe's connection to 127.0.0.1:`port`; return the hosts asked for."""
    asked: list[str] = []

    def resolve(host: str, _port: int, _timeout: float) -> list[tuple[int, object]]:
        asked.append(f"{host}:{_port}")
        return [(socket.AF_INET, ("127.0.0.1", port))]

    monkeypatch.setattr(pq_probe, "_resolve", resolve)
    return asked


def _free_port() -> int:
    """A port nothing listens on, so a connection to it is refused at once."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _write(root: Path, files: dict[str, object]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content, indent=2), encoding="utf-8")
    return root


def _mcp(*urls: str) -> dict[str, object]:
    return {"mcpServers": {f"s{i}": {"url": url} for i, url in enumerate(urls)}}


# --------------------------------------------------------------- the ClientHello


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, n: int) -> bytes:
        assert self.at + n <= len(self.data), "a length runs past its container"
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

    def end(self) -> None:
        assert self.at == len(self.data), "bytes left over after the last field"


def _parse_client_hello(record: bytes) -> dict[str, object]:
    """Every length in the record checked against what it holds (RFC 8446 4.1.2)."""
    outer = _Reader(record)
    assert outer.u8() == 22 and outer.take(2) == b"\x03\x01"
    handshake = _Reader(outer.vec16())
    outer.end()
    assert handshake.u8() == 1
    body = _Reader(handshake.take(int.from_bytes(handshake.take(3), "big")))
    handshake.end()
    assert body.take(2) == b"\x03\x03"
    body.take(32)
    session_id = body.vec8()
    suites = _Reader(body.vec16())
    compression = body.vec8()
    extensions = _Reader(body.vec16())
    body.end()
    parsed: dict[int, bytes] = {}
    while extensions.at < len(extensions.data):
        kind = extensions.u16()
        assert kind not in parsed, "an extension appears twice"
        parsed[kind] = extensions.vec16()
    cipher_suites = [suites.u16() for _ in range(len(suites.data) // 2)]
    suites.end()
    return {"session_id": session_id, "suites": cipher_suites, "compression": compression, "ext": parsed}


def _u16_list(data: bytes, prefix: int = 2) -> list[int]:
    reader = _Reader(data)
    inner = _Reader(reader.vec16() if prefix == 2 else reader.vec8())
    reader.end()
    values = [inner.u16() for _ in range(len(inner.data) // 2)]
    inner.end()
    return values


def _key_shares(data: bytes) -> list[tuple[int, bytes]]:
    reader = _Reader(data)
    entries = _Reader(reader.vec16())
    reader.end()
    shares = []
    while entries.at < len(entries.data):
        shares.append((entries.u16(), entries.vec16()))
    return shares


def _byte_decode12(data: bytes) -> list[int]:
    """FIPS 203 ByteDecode12: three bytes to two 12-bit coefficients."""
    out = []
    for i in range(0, len(data), 3):
        b0, b1, b2 = data[i:i + 3]
        out += [b0 | ((b1 & 0x0F) << 8), (b1 >> 4) | (b2 << 4)]
    return out


def test_the_client_hello_is_well_formed_and_offers_the_hybrid_first() -> None:
    hello = _parse_client_hello(pq_probe.client_hello("mcp.example.com"))
    ext = hello["ext"]
    assert isinstance(ext, dict)
    assert sorted(ext) == [0, 10, 13, 43, 51], "SNI, groups, signatures, versions, key shares and nothing else"
    assert hello["suites"] == [0x1301, 0x1302, 0x1303]
    assert hello["compression"] == b"\x00"
    assert len(hello["session_id"]) == 32  # type: ignore[arg-type]
    assert _u16_list(ext[43], prefix=1) == [0x0304], "TLS 1.3 only"
    assert _u16_list(ext[10]) == [0x11EC, 0x001D, 0x0017, 0x0018]
    assert 0x0403 in _u16_list(ext[13]) and 0x0804 in _u16_list(ext[13])
    names = _Reader(ext[0])
    entries = _Reader(names.vec16())
    names.end()
    assert entries.u8() == 0 and entries.vec16() == b"mcp.example.com"
    entries.end()
    shares = _key_shares(ext[51])
    assert [group for group, _ in shares] == [0x11EC, 0x001D]
    hybrid, x25519 = shares[0][1], shares[1][1]
    # RFC 10024 section 4.1: the ML-KEM-768 encapsulation key, then the X25519 share.
    assert len(hybrid) == 1216 and len(x25519) == 32


def test_the_encapsulation_key_passes_the_fips_203_modulus_check() -> None:
    """FIPS 203 section 7.2: ByteEncode12(ByteDecode12(ek)) must give ek back,
    which holds exactly when every coefficient is below q = 3329. A server MUST
    run the check (RFC 10024 section 4.2); OpenSSL 3.5 refuses a key that fails
    it with illegal_parameter, which evidence.md records."""
    coefficients: list[int] = []
    for _ in range(4):
        shares = _key_shares(_parse_client_hello(pq_probe.client_hello("h.example"))["ext"][51])  # type: ignore[index]
        key = shares[0][1][:1184]
        decoded = _byte_decode12(key[:1152])
        assert len(decoded) == 768
        assert max(decoded) < 3329
        coefficients += decoded
    assert max(coefficients) > 3200, "drawn from the whole range below q, not a corner of it"
    assert max(_byte_decode12(b"\xff" * 3)) == 4095, "the decoder sees a key that would fail"


def test_an_ip_literal_gets_no_server_name() -> None:
    """RFC 6066 forbids an address in server_name."""
    assert 0 not in _parse_client_hello(pq_probe.client_hello(None))["ext"]  # type: ignore[operator]


def test_hello_retry_random_is_sha256_of_its_name() -> None:
    assert pq_probe.HELLO_RETRY_RANDOM == HRR_RANDOM


# --------------------------------------------------------------- reading the reply


@pytest.mark.parametrize(
    ("reply", "outcome", "group", "retry"),
    [
        (_server_hello(0x11EC), pq_probe.HYBRID, "X25519MLKEM768", False),
        (_server_hello(0x001D), pq_probe.CLASSICAL, "x25519", False),
        (_server_hello(0x0018, retry=True), pq_probe.CLASSICAL, "secp384r1", True),
        (_server_hello(0x11EC, retry=True), pq_probe.HYBRID, "X25519MLKEM768", True),
        (_record(20, b"\x01") + _server_hello(0x001D), pq_probe.CLASSICAL, "x25519", False),
    ],
    ids=["hybrid", "x25519", "hrr-secp384r1", "hrr-hybrid", "after-ccs"],
)
def test_the_group_the_server_chose_is_read(serve, reply: bytes, outcome: str, group: str, retry: bool) -> None:
    server = serve(reply)
    result = pq_probe.probe("127.0.0.1", server.port, timeout=3)
    assert (result.outcome, result.group, result.retry, result.reason) == (outcome, group, retry, None)


def test_a_server_hello_split_across_records_is_read(serve) -> None:
    whole = _server_hello(0x001D)[5:]
    server = serve(_record(22, whole[:7]) + _record(22, whole[7:]))
    assert pq_probe.probe("127.0.0.1", server.port, timeout=3).group == "x25519"


@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        (_alert(40), "alert handshake_failure (40)"),
        (_alert(70), "alert protocol_version (70)"),
        (b"HTTP/1.1 400 Bad Request\r\n\r\n", "the reply is not TLS (it starts 'HTTP/')"),
        (b"\x00" * 40, "the reply is not TLS"),
        (b"", "closed the connection without a ServerHello"),
        (_record(23, b"x"), "application data before a ServerHello"),
        (_record(22, b"\x0b\x00\x00\x01\x00"), "handshake message 11 where a ServerHello belongs"),
        (_server_hello(0x0019), "selected secp521r1, which the ClientHello did not offer"),
        (_server_hello(0x001D, version=None), "did not select TLS 1.3"),
        (_server_hello(None), "carries no key_share"),
        (_record(22, b"\x02\x00\x00\x04\x03\x03\x00\x00"), "ServerHello is malformed"),
    ],
    ids=["alert-40", "alert-70", "http", "zeros", "closed", "appdata", "certificate-first",
         "unoffered-group", "tls12-hello", "no-key-share", "truncated"],
)
def test_an_answer_that_names_no_group_is_not_probed(serve, reply: bytes, reason: str) -> None:
    server = serve(reply)
    result = pq_probe.probe("127.0.0.1", server.port, timeout=3)
    assert result.outcome == pq_probe.NOT_PROBED and result.group is None
    assert reason in (result.reason or ""), result.reason


@pytest.mark.timing  # a wall-clock bound
def test_silence_is_not_probed_within_the_timeout(serve) -> None:
    server = serve(None)
    started = time.monotonic()
    result = pq_probe.probe("127.0.0.1", server.port, timeout=0.3)
    assert result.outcome == pq_probe.NOT_PROBED and result.reason == "no answer within 0.3 s"
    assert time.monotonic() - started < 2


def test_a_refused_connection_is_not_probed() -> None:
    # Windows refuses a closed loopback port only after about 2 s of SYN retries, so a
    # 2 s timeout there reads as "no answer"; 4 s leaves room for the refusal.
    result = pq_probe.probe("127.0.0.1", _free_port(), timeout=4)
    assert result.outcome == pq_probe.NOT_PROBED and "could not connect" in (result.reason or "")


@pytest.mark.timing  # a wall-clock bound
def test_a_slow_name_lookup_counts_against_the_same_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """getaddrinfo ignores socket timeouts, so the lookup is bounded separately."""
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: time.sleep(3))
    started = time.monotonic()
    result = pq_probe.probe("slow.example.test", 443, timeout=0.2)
    assert result.reason == "the name lookup took longer than 0.2 s"
    assert time.monotonic() - started < 1.5


def test_a_reply_without_a_server_hello_is_read_only_so_far() -> None:
    chunks = iter([_record(20, b"\x01")] * 20_000)
    buffer = b""

    def recv(n: int) -> bytes:
        nonlocal buffer
        while len(buffer) < n:
            buffer += next(chunks)
        out, buffer = buffer[:n], buffer[n:]
        return out

    with pytest.raises(pq_probe.NotProbed, match="first 65,536 bytes"):
        pq_probe.read_server_choice(recv)


def test_only_the_host_name_goes_out(serve, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The URL's path, query, user info and the server's headers stay home.

    The marker values are assembled here so no credential-shaped literal sits in
    the file for a secret scanner to report."""
    server = serve(_server_hello(0x001D))
    _route_to(monkeypatch, server.port)
    marks = {name: f"{name}-{os.urandom(4).hex()}" for name in ("login", "pw", "path", "query", "header")}
    _write(tmp_path, {".mcp.json": {"mcpServers": {"s": {
        "url": f"https://{marks['login']}:{marks['pw']}@mcp.example.test/{marks['path']}?q={marks['query']}",
        "headers": {"X-Marker": marks["header"]},
    }}}})
    pq_probe.probe_project(tmp_path)
    sent = b"".join(server.received)
    assert b"mcp.example.test" in sent
    for mark in marks.values():
        assert mark.encode() not in sent, mark


# --------------------------------------------------------------- targets


def test_targets_are_https_endpoints_the_project_names(tmp_path: Path) -> None:
    _write(tmp_path, {
        ".mcp.json": _mcp(
            "https://mcp.stripe.example/mcp",
            "https://MCP.Stripe.Example:443/other",   # the same endpoint
            "https://api.example.test:8443/mcp",
            "http://cleartext.example.test/mcp",      # not TLS
            "wss://socket.example.test/mcp",          # not https
            "https://localhost:8443/mcp",             # this machine
            "https://127.0.0.1/mcp",
            "https://${MCP_HOST}/mcp",                # a template
            "https://host.example.test:${PORT}/mcp",
            "https://[2001:db8::1]/mcp",              # an IPv6 literal
            "https://evil.example\\@good.example/",   # read two ways
        ),
        ".vscode/mcp.json": {"servers": {"v": {"type": "http", "url": "https://vscode.example.test/mcp"}}},
        ".windsurf/mcp.json": {"mcpServers": {"w": {"serverUrl": "https://windsurf.example.test/mcp"}}},
        ".gemini/settings.json": {"mcpServers": {"g": {"httpUrl": "https://gemini.example.test/mcp"}}},
        "agent-card.json": {
            "name": "a", "url": "https://agent.example.test/a2a",
            "additionalInterfaces": [{"url": "https://grpc.example.test:9443", "transport": "GRPC"}],
            "supportedInterfaces": [{"url": "https://v1.example.test/a2a"}],
        },
    })
    targets = pq_probe.collect_targets(tmp_path)
    assert [(t.host, t.port) for t in targets] == [
        ("agent.example.test", 443),
        ("api.example.test", 8443),
        ("gemini.example.test", 443),
        ("grpc.example.test", 9443),
        ("mcp.stripe.example", 443),
        ("v1.example.test", 443),
        ("vscode.example.test", 443),
        ("windsurf.example.test", 443),
    ]
    stripe = next(t for t in targets if t.host == "mcp.stripe.example")
    assert stripe.sites == (pq_probe.Site(".mcp.json", 4), pq_probe.Site(".mcp.json", 7))


def test_the_users_home_config_is_never_read(tmp_path: Path) -> None:
    home = Path.home()
    _write(home, {".claude.json": _mcp("https://home.example.test/mcp")})
    _write(tmp_path / "p", {".mcp.json": _mcp("https://project.example.test/mcp")})
    assert [t.host for t in pq_probe.collect_targets(tmp_path / "p")] == ["project.example.test"]


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://mcp.example.com/mcp", ("mcp.example.com", 443)),
        ("https://mcp.example.com:443/mcp", ("mcp.example.com", 443)),
        ("https://mcp.example.com:8443", ("mcp.example.com", 8443)),
        ("https://someone@mcp.example.com/x?q=1", ("mcp.example.com", 443)),
        ("https://203.0.113.7/mcp", ("203.0.113.7", 443)),
        ("https://mcp.example.com:0/", None),
        ("https://mcp.example.com:99999/", None),
        ("https://mcp.example.com:{{port}}/", None),
        ("https:mcp.example.com:${PORT}/", None),
        ("https:/mcp.example.com:8443/", ("mcp.example.com", 8443)),
        ("https://" + "a" * 250 + ".example/", None),
        ("http://mcp.example.com/", None),
        (42, None),
    ],
)
def test_endpoint(url: object, expected: tuple[str, int] | None) -> None:
    assert pq_probe.endpoint(url) == expected


# --------------------------------------------------------------- the project probe


def test_a_classical_choice_files_a_finding_at_every_site(serve, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server = serve(_server_hello(0x001D))
    asked = _route_to(monkeypatch, server.port)
    _write(tmp_path, {
        ".mcp.json": _mcp("https://mcp.stripe.example/mcp"),
        ".cursor/mcp.json": _mcp("https://mcp.stripe.example/sse"),
    })
    report = pq_probe.probe_project(tmp_path)
    assert asked == ["mcp.stripe.example:443"], "one probe per endpoint"
    assert [(f.rule_id, f.file_path, f.line_number) for f in report.findings] == [
        (RULE, ".cursor/mcp.json", 4), (RULE, ".mcp.json", 4),
    ]
    text = report.findings[0].evidence
    assert text.startswith("mcp.stripe.example:443 chose x25519 in its ServerHello when offered "
                           "X25519MLKEM768 and x25519 key shares")
    assert "probed at 20" in text and "Z (UTC)" in text
    assert "does not show what the agent's own TLS runtime negotiates" in text
    assert redact_evidence(text) == text, "nothing in the evidence reads as a credential"


def test_a_hybrid_choice_files_nothing(serve, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server = serve(_server_hello(0x11EC))
    _route_to(monkeypatch, server.port)
    _write(tmp_path, {".mcp.json": _mcp("https://api.example.test/mcp")})
    report = pq_probe.probe_project(tmp_path)
    assert report.findings == () and report.count(pq_probe.HYBRID) == 1
    assert report.stderr_lines()[-1].endswith("1 endpoint(s), 1 chose X25519MLKEM768, 0 chose a classical group, 0 not probed.")


def test_at_most_ten_endpoints_are_probed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The cap and the timeout are the ones the rule's limitations name."""
    assert (pq_probe.MAX_TARGETS, pq_probe.TIMEOUT_SECONDS) == (10, 5.0)
    limitations = RULES[RULE].limitations
    assert f"at most {pq_probe.MAX_TARGETS} distinct host and port pairs" in limitations
    assert f"{pq_probe.TIMEOUT_SECONDS:g} seconds in all" in limitations
    asked = _route_to(monkeypatch, _free_port())
    _write(tmp_path, {".mcp.json": _mcp(*(f"https://h{i:02d}.example.test/mcp" for i in range(12)))})
    report = pq_probe.probe_project(tmp_path)
    assert len(asked) == 10 and asked[-1] == "h09.example.test:443"
    assert [t.host for t in report.over_cap] == ["h10.example.test", "h11.example.test"]
    lines = report.stderr_lines()
    assert "TLS probe: h11.example.test:443 not probed: over the cap of 10 endpoints per run." in lines
    assert lines[-1].endswith("12 endpoint(s), 0 chose X25519MLKEM768, 0 chose a classical group, 12 not probed.")


def test_a_proxy_is_not_used_and_the_summary_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.test:3128")
    _route_to(monkeypatch, _free_port())
    _write(tmp_path, {".mcp.json": _mcp("https://behind.example.test/mcp")})
    lines = pq_probe.probe_project(tmp_path).stderr_lines()
    assert lines[0].startswith("TLS probe: behind.example.test:443 not probed: could not connect")
    assert "HTTPS_PROXY is set; the probe connects directly and does not use it." in lines[-1]


def test_nothing_to_probe_says_so(tmp_path: Path) -> None:
    _write(tmp_path, {".mcp.json": _mcp("https://localhost/mcp")})
    report = pq_probe.probe_project(tmp_path)
    assert report.results == () and "found no https MCP server" in report.stderr_lines()[0]


# --------------------------------------------------------------- the CLI


def _runner() -> CliRunner:
    try:
        return CliRunner(mix_stderr=False)  # type: ignore[call-arg]
    except TypeError:
        return CliRunner()


def test_scan_probe_tls_reports_a_classical_endpoint(serve, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server = serve(_server_hello(0x001D))
    _route_to(monkeypatch, server.port)
    _write(tmp_path, {".mcp.json": _mcp("https://mcp.stripe.example/mcp")})
    result = _runner().invoke(cli, [
        "scan", str(tmp_path), "--probe-tls", "--severity", "info", "--format", "json", "--fail-on", "none",
        "--rules", "AAK-MCP-001",  # the filters run before the probe's findings join
    ])
    assert result.exit_code == 0, result.output
    findings = [f for f in json.loads(result.stdout)["findings"] if f["ruleId"] == RULE]
    assert [(f["filePath"], f["lineNumber"], f["severity"]) for f in findings] == [(".mcp.json", 4, "info")]
    assert "1 chose a classical group" in result.stderr


def test_the_default_floor_hides_the_finding_and_stderr_says_so(serve, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server = serve(_server_hello(0x001D))
    _route_to(monkeypatch, server.port)
    _write(tmp_path, {".mcp.json": _mcp("https://mcp.stripe.example/mcp")})
    result = _runner().invoke(cli, ["scan", str(tmp_path), "--probe-tls", "--format", "json"])
    assert RULE not in result.stdout
    assert f"{RULE} is INFO: pass --severity info to see its findings." in result.stderr


def test_no_probe_runs_without_the_option(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _route_to(monkeypatch, _free_port())
    _write(tmp_path, {
        ".mcp.json": _mcp("https://mcp.stripe.example/mcp"),
        # The repository's own config cannot switch the probe on.
        ".agent-audit-kit.yml": "probe-tls: true\nprobe_tls: true\nseverity: info\n",
    })
    result = _runner().invoke(cli, ["scan", str(tmp_path), "--format", "json", "--fail-on", "none"])
    assert result.exit_code == 0, result.output
    assert asked == []
    assert RULE not in result.stdout and "TLS probe" not in result.stderr


def test_the_rule_text_keeps_to_what_a_probe_can_say() -> None:
    rule = RULES[RULE]
    text = " ".join((rule.title, rule.description, rule.remediation, rule.limitations)).lower()
    for claim in ("quantum-safe", "quantum safe", "broken", "is vulnerable"):
        assert claim not in text, claim
    assert rule.remediation.index("X25519MLKEM768") < rule.remediation.index("P-384")
