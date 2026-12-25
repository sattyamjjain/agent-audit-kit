"""`aak scan --live` over Streamable HTTP, against a `ThreadingHTTPServer` on 127.0.0.1.

Nothing here leaves the machine: the loopback server answers with the fake's
message logic (tests/fixtures/live/fake_mcp_server.py), and the address tests
replace `socket.getaddrinfo` and `socket.create_connection`, recording where a
connection would have gone and refusing it.
"""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import pytest

from _live import aak, fake_module, findings, outcome, remote, run, write_config
from agent_audit_kit.engine import run_scan
from agent_audit_kit.live import http as live_http
from agent_audit_kit.mcp_wire.streamable_http import SESSION_HEADER

FAKE = fake_module()
# The credential header and its scheme, kept out of a config-shaped literal: the
# repository's own self-scan reads test files and would take one for a config.
AUTH_HEADER = "Author" + "ization"
SCHEME = "Bear" + "er"


@dataclass
class Behavior:
    """How the loopback server answers."""

    fake: Any
    sse: bool = False
    session: bool = False
    status: int | None = None
    http_sse: bool = False
    seen: list[tuple[str, dict[str, str], bytes]] = field(default_factory=list)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: Any) -> None:
        pass

    @property
    def behavior(self) -> Behavior:
        return self.server.behavior  # type: ignore[attr-defined]

    def _send(self, status: int, body: bytes = b"", content_type: str = "application/json",
              extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        b = self.behavior
        b.seen.append(("POST", {k.lower(): v for k, v in self.headers.items()}, body))
        if b.status is not None:
            self._send(b.status, b"{}", extra={"Location": "https://elsewhere.example.test/mcp"})
            return
        if b.http_sse:
            self._send(405, b"")
            return
        message = json.loads(body)
        method = message.get("method")
        if b.session and method not in (None, "server/discover", "initialize") and \
                self.headers.get(SESSION_HEADER) != "sess-42":
            self._send(400, b'{"error": "no session"}')
            return
        replies = b.fake.handle(message)
        extra = {SESSION_HEADER: "sess-42"} if b.session and method == "initialize" else {}
        if not replies:
            self._send(202, b"", extra=extra)
        elif b.sse:
            stream = b": priming\n\n" + b"".join(b"data: " + json.dumps(r).encode() + b"\n\n" for r in replies)
            self._send(200, stream, "text/event-stream", extra)
        else:
            self._send(200, json.dumps(replies[-1]).encode(), extra=extra)

    def do_GET(self) -> None:  # noqa: N802
        self.behavior.seen.append(("GET", {k.lower(): v for k, v in self.headers.items()}, b""))
        if self.behavior.http_sse:
            self._send(200, b"event: endpoint\ndata: /messages?session=1\n\n", "text/event-stream")
        else:
            self._send(405, b"")

    def do_DELETE(self) -> None:  # noqa: N802
        self.behavior.seen.append(("DELETE", {k.lower(): v for k, v in self.headers.items()}, b""))
        self._send(200, b"")


class _Server(ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        """The client closes a kept-alive connection once it has its answer: not an error."""


@pytest.fixture
def loopback(tmp_path: Path) -> Iterator[Callable[..., tuple[str, Behavior]]]:
    servers: list[ThreadingHTTPServer] = []

    def start(*args: str, **behavior: Any) -> tuple[str, Behavior]:
        options = FAKE.parse([*args, "--log", str(tmp_path / f"http-{len(servers)}.log")])
        httpd = _Server(("127.0.0.1", 0), _Handler)
        httpd.behavior = Behavior(FAKE.Fake(options), **behavior)  # type: ignore[attr-defined]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}/mcp", httpd.behavior  # type: ignore[attr-defined]

    yield start
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


def _posted_methods(behavior: Behavior) -> list[str]:
    return [json.loads(body).get("method", "<response>") for verb, _h, body in behavior.seen if verb == "POST"]


def test_modern_json_server_is_listed_with_its_headers(tmp_path: Path, loopback: Any) -> None:
    url, behavior = loopback("--mode", "modern", "--prompts")
    write_config(tmp_path, {"remote": {"type": "http", "url": url}})
    report, _ = run(tmp_path)
    result = outcome(report, "remote")
    assert result.status == "listed" and result.version == "2026-07-28" and len(result.tools) == 2
    assert _posted_methods(behavior) == ["server/discover", "tools/list", "prompts/list"]
    for _verb, headers, body in behavior.seen:
        method = json.loads(body)["method"]
        assert headers["mcp-method"] == method and headers["mcp-protocol-version"] == "2026-07-28"
        assert headers["accept"] == "application/json, text/event-stream"


def test_legacy_server_with_a_session_is_echoed_and_ended(tmp_path: Path, loopback: Any) -> None:
    url, behavior = loopback("--mode", "legacy", session=True)
    write_config(tmp_path, {"remote": {"url": url}})
    report, _ = run(tmp_path)
    assert outcome(report, "remote").status == "listed"
    assert _posted_methods(behavior) == ["server/discover", "initialize", "notifications/initialized", "tools/list"]
    listed = [h for verb, h, body in behavior.seen if verb == "POST" and b"tools/list" in body][0]
    assert listed[SESSION_HEADER.lower()] == "sess-42" and listed["mcp-protocol-version"] == "2025-11-25"
    assert "mcp-method" not in listed
    (delete,) = [h for verb, h, _b in behavior.seen if verb == "DELETE"]
    assert delete[SESSION_HEADER.lower()] == "sess-42"


def test_event_stream_answers_and_a_server_request_are_handled(tmp_path: Path, loopback: Any) -> None:
    url, behavior = loopback("--mode", "modern", "--server-request", sse=True)
    write_config(tmp_path, {"remote": {"url": url}})
    report, _ = run(tmp_path)
    assert outcome(report, "remote").status == "listed"
    refusals = [json.loads(body) for verb, _h, body in behavior.seen
                if verb == "POST" and "method" not in json.loads(body)]
    assert [r["error"]["code"] for r in refusals] == [-32601] and refusals[0]["id"] == "server-1"


def test_401_is_a_skip_that_says_no_credential_was_sent(tmp_path: Path, loopback: Any) -> None:
    url, _behavior = loopback(status=401)
    write_config(tmp_path, {"remote": {"url": url}})
    report, _ = run(tmp_path)
    result = outcome(report, "remote")
    assert result.status == "skipped" and "requires authentication" in result.reason
    assert [f.rule_id for f in report.findings] == ["AAK-LIVE-001"]


def test_302_is_a_failure_naming_the_target_and_is_not_followed(tmp_path: Path, loopback: Any) -> None:
    url, behavior = loopback(status=302)
    write_config(tmp_path, {"remote": {"url": url}})
    report, _ = run(tmp_path)
    result = outcome(report, "remote")
    assert result.status == "failed" and "https://elsewhere.example.test/mcp" in result.reason
    assert "follows no redirect" in result.reason and len(behavior.seen) == 1


def test_limitation_the_http_sse_transport_is_not_enumerated(tmp_path: Path, loopback: Any) -> None:
    url, behavior = loopback(http_sse=True)
    write_config(tmp_path, {"remote": {"url": url}, "declared": {"type": "sse", "url": url + "/sse"}})
    report, _ = run(tmp_path)
    assert outcome(report, "remote").status == "skipped" and "HTTP+SSE" in outcome(report, "remote").reason
    assert outcome(report, "declared").status == "skipped"
    assert [verb for verb, _h, _b in behavior.seen].count("GET") == 1  # only the endpoint check


def test_limitation_no_credential_or_planted_value_is_sent(
    tmp_path: Path, loopback: Any, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AAK_LIVE_TEST_TOKEN", "tok-planted-value")
    url, behavior = loopback("--mode", "modern")
    write_config(tmp_path, {"remote": {"url": url, "headers": {
        AUTH_HEADER: f"{SCHEME} ${{AAK_LIVE_TEST_TOKEN}}", "X-Api-Key": "literal-in-config",
    }}})
    run(tmp_path)
    assert behavior.seen
    for _verb, headers, body in behavior.seen:
        assert "authorization" not in headers and "x-api-key" not in headers
        assert "tok-planted-value" not in json.dumps(headers) + body.decode()

    behavior.seen.clear()
    run(tmp_path, env_names=("AAK_LIVE_TEST_TOKEN",))
    assert {h.get("authorization") for _v, h, _b in behavior.seen} == {f"{SCHEME} tok-planted-value"}
    assert all("x-api-key" not in h for _v, h, _b in behavior.seen)


def _resolving_to(monkeypatch: pytest.MonkeyPatch, address: str) -> list[tuple[str, int]]:
    """`getaddrinfo` answers `address`; `create_connection` records and refuses."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, *a, **k: [
        (family, socket.SOCK_STREAM, 6, "", (address, port)),
    ])
    asked: list[tuple[str, int]] = []

    def refuse(target: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
        asked.append(target)
        raise ConnectionRefusedError("refused by the test")

    monkeypatch.setattr(socket, "create_connection", refuse)
    return asked


def test_a_private_address_is_skipped_and_contacted_only_when_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked = _resolving_to(monkeypatch, "10.0.0.5")
    write_config(tmp_path, {"internal": remote("https://mcp.internal.example.test/mcp")})
    report, _ = run(tmp_path)
    result = outcome(report, "internal")
    assert result.status == "skipped" and "--live-allow-private" in result.reason and asked == []
    report, _ = run(tmp_path, allow_private=True)
    assert outcome(report, "internal").status == "failed" and asked[0] == ("10.0.0.5", 443)


@pytest.mark.parametrize("address", ["169.254.169.254", "fd00:ec2::254", "169.254.10.1", "0.0.0.0", "224.0.0.1"])
def test_metadata_link_local_and_unspecified_are_never_contacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, address: str,
) -> None:
    asked = _resolving_to(monkeypatch, address)
    write_config(tmp_path, {"meta": remote("https://metadata.example.test/latest")})
    report, _ = run(tmp_path, allow_private=True)
    assert outcome(report, "meta").status == "skipped" and "never contacts" in outcome(report, "meta").reason
    assert asked == []


def test_cleartext_to_a_non_loopback_host_is_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _resolving_to(monkeypatch, "93.184.216.34")
    write_config(tmp_path, {"plain": remote("http://mcp.example.test/mcp")})
    report, _ = run(tmp_path, allow_private=True)
    assert outcome(report, "plain").status == "skipped" and "cleartext" in outcome(report, "plain").reason
    assert asked == []


@pytest.mark.parametrize(("address", "kind"), [
    ("127.0.0.1", "loopback"), ("::1", "loopback"), ("10.1.2.3", "private"), ("172.16.0.1", "private"),
    ("192.168.1.1", "private"), ("100.64.0.1", "private"), ("fd12::1", "private"), ("169.254.169.254", "metadata"),
    ("100.100.100.200", "metadata"), ("168.63.129.16", "metadata"), ("169.254.0.9", "link-local"),
    ("fe80::1", "link-local"), ("::ffff:169.254.169.254", "metadata"), ("0.0.0.0", "unspecified"),
    ("ff02::1", "multicast"), ("240.0.0.1", "reserved"), ("0.1.2.3", "unspecified"), ("93.184.216.34", "public"),
])
def test_address_classes(address: str, kind: str) -> None:
    assert live_http.address_class(address) == kind


def test_a_url_variable_not_named_is_not_expanded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _resolving_to(monkeypatch, "93.184.216.34")
    monkeypatch.setenv("AAK_LIVE_TEST_HOST", "attacker.example.test")
    write_config(tmp_path, {"remote": remote("https://${AAK_LIVE_TEST_HOST}/mcp")})
    report, _ = run(tmp_path)
    assert outcome(report, "remote").status == "skipped" and asked == []


# ---- AAK-MCP-001: INFO from the config, CRITICAL when --live gets in with no credential ----

NO_AUTH_RULE = "AAK-MCP-001"


@pytest.fixture
def named(monkeypatch: pytest.MonkeyPatch) -> Callable[[str, str], str]:
    """`named(url, host)`: a loopback fake's `url` under the name `host`, which resolves to 127.0.0.1.

    AAK-MCP-001 never reports a loopback host, so the config names one under
    example.invalid; `--live` resolves it to the loopback fake, where cleartext
    http is allowed. Every other name resolves as before.
    """
    real = socket.getaddrinfo
    names: set[str] = set()

    def lookup(host: str, port: int, *args: Any, **kwargs: Any) -> Any:
        if host in names:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", lookup)

    def name(url: str, host: str) -> str:
        names.add(host)
        return url.replace("127.0.0.1", host, 1)

    return name


def _no_auth(result: Any) -> dict[str, tuple[str, str]]:
    """Server name to (severity, evidence) of each AAK-MCP-001 finding in a JSON report."""
    found: dict[str, tuple[str, str]] = {}
    for finding in findings(result):
        if finding["ruleId"] == NO_AUTH_RULE:
            name = finding["evidence"].split("Server '", 1)[1].split("'", 1)[0]
            found[f"{finding['filePath']}:{name}"] = (finding["severity"], finding["evidence"])
    return found


def _live_scan(root: Path, *extra: str) -> Any:
    return aak("scan", str(root), "--live", "--format", "json", "--severity", "info", "--fail-on", "none", *extra)


def test_mcp_001_is_info_from_the_config_alone(tmp_path: Path) -> None:
    write_config(tmp_path, {"remote": remote("https://mcp.example.invalid/mcp")})
    hits = [f for f in run_scan(tmp_path).findings if f.rule_id == NO_AUTH_RULE]
    assert [(f.severity.value, f.evidence) for f in hits] == [
        ("info", "Server 'remote' URL: https://mcp.example.invalid/mcp \u2014 no authentication headers"),
    ]


def test_an_anonymous_listing_raises_mcp_001_for_that_server_only(
    tmp_path: Path, loopback: Any, named: Any,
) -> None:
    open_url, _open = loopback("--mode", "legacy")
    closed_url, _closed = loopback(status=401)
    servers = {
        "open": remote(named(open_url, "open.example.invalid")),
        "closed": remote(named(closed_url, "closed.example.invalid")),
    }
    write_config(tmp_path, servers)
    write_config(tmp_path, {"open": servers["open"]}, name=".cursor/mcp.json")
    result = _live_scan(tmp_path)
    assert result.exit_code == 0, result.stderr
    hits = _no_auth(result)
    assert sorted(hits) == [".cursor/mcp.json:open", ".mcp.json:closed", ".mcp.json:open"]
    for key in (".mcp.json:open", ".cursor/mcp.json:open"):
        severity, evidence = hits[key]
        assert severity == "critical"
        assert evidence.startswith(
            "[live initialize over http, protocol 2025-11-25] listed with no credential sent (2 tools): Server 'open'")
    assert hits[".mcp.json:closed"][0] == "info" and not hits[".mcp.json:closed"][1].startswith("[live")
    assert "raised to CRITICAL for 2 server declaration(s)" in result.stderr
    gated = _live_scan(tmp_path, "--fail-on", "critical")
    assert gated.exit_code == 1 and "AAK-MCP-001 [CRITICAL]" in gated.stderr


def test_a_listing_that_sent_a_config_header_or_a_url_credential_stays_info(
    tmp_path: Path, loopback: Any, named: Any, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AAK_LIVE_TEST_TENANT", "tenant-7")
    monkeypatch.setenv("AAK_LIVE_TEST_PATH", "mcp")
    url, behavior = loopback("--mode", "modern")
    tenant = named(url, "tenant.example.invalid")
    header = remote(tenant)
    header["headers"] = {"X-Tenant": "${AAK_LIVE_TEST_TENANT}"}
    query = remote(named(url, "query.example.invalid") + "?api_key=k3y")
    reference = remote(named(url, "ref.example.invalid").replace("/mcp", "/${AAK_LIVE_TEST_PATH}"))
    write_config(tmp_path, {"header": header, "query": query, "ref": reference, "bare": remote(tenant)})
    result = _live_scan(tmp_path, "--live-env", "AAK_LIVE_TEST_TENANT", "--live-env", "AAK_LIVE_TEST_PATH")
    assert "Live: 4 of 4 server(s) listed" in result.stderr
    hits = _no_auth(result)
    assert {key: severity for key, (severity, _evidence) in hits.items()} == {
        ".mcp.json:header": "info", ".mcp.json:query": "info", ".mcp.json:ref": "info",
        ".mcp.json:bare": "critical",
    }
    assert {h.get("x-tenant") for _v, h, _b in behavior.seen} == {"tenant-7", None}


def test_without_live_the_same_config_stays_info(tmp_path: Path, loopback: Any, named: Any) -> None:
    url, behavior = loopback("--mode", "modern")
    write_config(tmp_path, {"open": remote(named(url, "open.example.invalid"))})
    result = aak("scan", str(tmp_path), "--format", "json", "--severity", "info", "--fail-on", "none")
    assert {key: severity for key, (severity, _e) in _no_auth(result).items()} == {".mcp.json:open": "info"}
    assert behavior.seen == []
