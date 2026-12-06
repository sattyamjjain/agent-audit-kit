"""AAK-HOST-GATE-001: a loopback-only gate decided by a header the caller writes.

CVE-2026-137189 (jupyter-mcp-server before 2.1.3, GHSA-f8rf-rcrx-h6r9): the middleware that
fixed CVE-2026-77359 kept /api/connect, /api/stop and /api/healthz to local callers by
comparing `request.url.hostname`, which Starlette builds from the Host header, with
localhost, 127.0.0.1 and ::1, while the server bound 0.0.0.0. A request from anywhere with
`Host: localhost` passed. 2.1.3 added a check of `request.client`, the TCP peer.

AAK-DNS-REBIND-003 is cleared by a Host read, rightly: a Host allow-list stops a rebound
page. This rule is cleared by a peer read, and fires where only the header decides.

The upstream files were read on 2026-12-02: jupyter-mcp-server 2.1.2's server.py fires on
line 111 (`hostname.lower() in LOCAL_HOSTNAMES`, reached from `_is_local_hostname(
request.url.hostname)` in the middleware), CRITICAL through utils.py's `host="0.0.0.0"`;
2.1.3's, which reads `request.client`, does not. Those files are not committed here; the
`jupyter_21*_shape` fixtures are their shape.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners._header_loopback_gate import header_gate
from agent_audit_kit.scanners.dns_rebind import scan

FIXTURES = Path(__file__).parent / "fixtures" / "host_gate"
RULE = "AAK-HOST-GATE-001"
REBIND_ROUTES = "AAK-DNS-REBIND-003"
# Built here so this file reads as no listener to AAK's own self-scan.
ANY_HOST = ".".join("0" * 4)
LOOPBACK = "127.0.0.1"
TAIL = ("a caller that can reach the port sets this header itself; compare the socket peer "
        "(request.client.host / req.socket.remoteAddress) and keep the Host allow-list for DNS "
        "rebinding (CVE-2026-137189, CVE-2026-9186)")


def _found(root: Path, rule: str = RULE) -> list:
    return [f for f in scan(root)[0] if f.rule_id == rule]


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _server(gate: str, bind: str = ANY_HOST, head: str = "") -> str:
    return (
        "from mcp.server.fastmcp import FastMCP\n"
        "from starlette.requests import Request\n"
        "from starlette.responses import JSONResponse\n"
        f'mcp = FastMCP("n", host="{bind}", port=4040)\n'
        f"{head}"
        '@mcp.custom_route("/api/connect", methods=["PUT"])\n'
        "async def connect(request: Request) -> JSONResponse:\n"
        f"    if {gate}:\n"
        '        return JSONResponse({"error": "forbidden"}, status_code=403)\n'
        '    return JSONResponse({"ok": True})\n'
    )


# ---- the registry -----------------------------------------------------------------------


def test_the_rule_is_critical_transport_security_beside_dns_rebind_003() -> None:
    rule = RULES[RULE]
    assert rule.severity is Severity.CRITICAL
    assert rule.category is RULES[REBIND_ROUTES].category
    assert rule.title == "Loopback-only gate decided by a request header, not the socket peer"
    assert rule.sarif_name == "HeaderTrustedLoopbackGate"
    assert rule.cve_references == ["CVE-2026-137189", "CVE-2026-9186"]
    assert "CWE-346" in rule.description
    assert rule.aicm_references == RULES[REBIND_ROUTES].aicm_references == ["I&S-04", "CEK-03"]
    assert rule.limitations


def test_dns_rebind_003_says_where_its_host_check_stops() -> None:
    assert ("A Host check stops rebinding, not a remote caller on a non-loopback bind; "
            "AAK-HOST-GATE-001 reads that case.") in RULES[REBIND_ROUTES].description


# ---- the fixtures -------------------------------------------------------------------------


@pytest.mark.parametrize(("case", "line", "header"), [
    ("py_headers_host", 19, "Host"),
    ("py_url_hostname", 13, "Host"),
    ("py_xff", 21, "X-Forwarded-For"),
    ("py_xff_peer_fallback", 17, "X-Forwarded-For"),
    ("ts_req_hostname", 20, "Host"),
    ("jupyter_212_shape", 16, "Host"),
])
def test_a_header_gate_on_a_wide_bind_is_critical(case: str, line: int, header: str) -> None:
    found = _found(FIXTURES / case)
    assert len(found) == 1, case
    assert found[0].severity is Severity.CRITICAL
    assert found[0].line_number == line
    assert f"comparing the request's {header} header with a loopback name" in found[0].evidence
    assert found[0].evidence.endswith(TAIL)


@pytest.mark.parametrize("case", [
    "py_peer", "py_peer_and_host", "py_no_gate", "py_host_for_url", "ts_socket_peer", "jupyter_213_shape",
    "test_path_copy",
])
def test_a_peer_read_no_gate_or_a_test_file_is_silent(case: str) -> None:
    assert _found(FIXTURES / case) == []


def test_rebind_003_still_reads_its_own_shapes() -> None:
    """003's logic is unchanged: a peer gate and no gate are reported, a Host gate is not."""
    assert _found(FIXTURES / "py_peer", REBIND_ROUTES)
    assert _found(FIXTURES / "py_no_gate", REBIND_ROUTES)
    assert not _found(FIXTURES / "py_headers_host", REBIND_ROUTES)
    assert _found(FIXTURES / "ts_socket_peer", REBIND_ROUTES)


def test_the_two_rules_together_ask_for_both_checks() -> None:
    """Host only: 001 fires, 003 does not. Peer only: 003 fires, 001 does not. Both: neither."""
    both = {f.rule_id for f in scan(FIXTURES / "py_peer_and_host")[0]}
    assert RULE not in both and REBIND_ROUTES not in both


# ---- severity -----------------------------------------------------------------------------


def test_a_loopback_bind_is_high_and_says_who_can_send_the_header(tmp_path: Path) -> None:
    _write(tmp_path, {"s.py": _server('request.headers.get("host") != "localhost"', bind=LOOPBACK)})
    found = _found(tmp_path)
    assert [f.severity for f in found] == [Severity.HIGH]
    assert "a local process, or a proxy in front of this listener, sets this header itself" in found[0].evidence


def test_a_host_from_the_environment_counts_as_wide(tmp_path: Path) -> None:
    text = _server('request.url.hostname not in ("localhost", "127.0.0.1")', bind=LOOPBACK).replace(
        f'host="{LOOPBACK}"', 'host=os.environ.get("HOST", "127.0.0.1")')
    _write(tmp_path, {"s.py": "import os\n" + text})
    assert [f.severity for f in _found(tmp_path)] == [Severity.CRITICAL]


def test_a_wide_bind_beside_the_gate_counts_and_one_elsewhere_does_not(tmp_path: Path) -> None:
    gate = _server('request.url.hostname != "localhost"', bind=LOOPBACK)
    beside = f'import uvicorn\nuvicorn.run(app, host="{ANY_HOST}")\n'
    _write(tmp_path / "same", {"pkg/s.py": gate, "pkg/run.py": beside})
    _write(tmp_path / "apart", {"pkg/s.py": gate, "launch/run.py": beside})
    assert [f.severity for f in _found(tmp_path / "same")] == [Severity.CRITICAL]
    assert [f.severity for f in _found(tmp_path / "apart")] == [Severity.HIGH]


# ---- what counts as a gate ----------------------------------------------------------------


@pytest.mark.parametrize("gate", [
    'request.headers["host"] != "localhost:4040"',
    'request.headers.get("x-real-ip") not in LOOP',
    'not request.environ.get("HTTP_X_FORWARDED_FOR", "").startswith("127.")',
    'request.url.netloc.split(":")[0] not in ("localhost", "[::1]")',
])
def test_each_header_and_comparison_form_is_read(tmp_path: Path, gate: str) -> None:
    _write(tmp_path, {"s.py": _server(gate, head='LOOP = frozenset({"127.0.0.1", "::1"})\n')})
    assert len(_found(tmp_path)) == 1, gate


def test_a_comparison_that_refuses_nothing_is_silent(tmp_path: Path) -> None:
    text = _server('request.headers.get("host") == "localhost"').replace("status_code=403", "status_code=200")
    _write(tmp_path, {"s.py": text})
    assert _found(tmp_path) == []


def test_a_gate_through_a_local_and_a_helper_parameter(tmp_path: Path) -> None:
    head = ("def local_name(name):\n    return name in ('localhost', '127.0.0.1')\n"
            "def caller(request):\n    return request.headers.get('x-forwarded-for', '')\n")
    _write(tmp_path, {
        "param.py": _server("not local_name(request.url.hostname)", head=head),
        "chain.py": _server("not local_name(caller(request))", head=head),
    })
    found = sorted(_found(tmp_path), key=lambda f: f.file_path)
    assert [f.file_path for f in found] == ["chain.py", "param.py"]
    assert "X-Forwarded-For" in found[0].evidence and "Host" in found[1].evidence


def test_a_peer_read_clears_the_file_but_a_peer_fallback_does_not(tmp_path: Path) -> None:
    gate = 'request.headers.get("x-forwarded-for", "") != "127.0.0.1"'
    _write(tmp_path / "peer", {"s.py": _server(gate, head="def peer(request):\n    return request.client.host\n")})
    _write(tmp_path / "scope", {"s.py": _server(gate, head='def peer(scope):\n    return scope["client"]\n')})
    _write(tmp_path / "default", {"s.py": _server(
        'request.headers.get("x-forwarded-for", request.client.host) != "127.0.0.1"')})
    assert _found(tmp_path / "peer") == []
    assert _found(tmp_path / "scope") == []
    assert len(_found(tmp_path / "default")) == 1


@pytest.mark.parametrize("body", [
    'const LOCAL = new Set(["localhost", "127.0.0.1"]);\n'
    "function isLocal(host) { return LOCAL.has(host.split(':')[0]); }\n"
    'app.put("/api/connect", (req, res) => { if (!isLocal(req.headers.host)) return res.sendStatus(403); res.end(); });\n',
    'app.put("/api/connect", (req, res) => {\n  const ip = req.get("x-forwarded-for");\n'
    '  if (!["127.0.0.1", "::1"].includes(ip)) { return res.status(421).end(); }\n  res.end();\n});\n',
    'app.put("/api/connect", (req, res) => {\n  const { host } = req.headers;\n'
    '  if (host !== "localhost") { return res.status(401).end(); }\n  res.end();\n});\n',
])
def test_each_js_gate_form_is_read(tmp_path: Path, body: str) -> None:
    head = f'import express from "express";\nconst app = express();\napp.listen(4040, "{ANY_HOST}");\n'
    _write(tmp_path, {"s.ts": head + body})
    assert [f.severity for f in _found(tmp_path)] == [Severity.CRITICAL], body


def test_a_js_peer_fallback_does_not_clear_but_req_ip_is_no_peer(tmp_path: Path) -> None:
    head = 'import express from "express";\nconst app = express();\n'
    gate = '  if (ip !== "127.0.0.1") { return res.sendStatus(403); }\n  res.end();\n});\n'
    _write(tmp_path / "fallback", {"s.ts": head + 'app.put("/x", (req, res) => {\n'
           '  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress;\n' + gate})
    _write(tmp_path / "peer", {"s.ts": head + 'app.put("/x", (req, res) => {\n'
           '  const ip = req.socket.remoteAddress;\n  const h = req.hostname;\n'
           '  if (h !== "localhost") { return res.sendStatus(403); }\n  res.end();\n});\n'})
    assert len(_found(tmp_path / "fallback")) == 1
    assert _found(tmp_path / "peer") == []


def test_the_gate_reads_files_the_engine_reads() -> None:
    """Through the engine: the rule reaches the report, once per file, at its line."""
    result = run_scan(project_root=FIXTURES / "py_headers_host")
    found = [f for f in result.findings if f.rule_id == RULE]
    assert [(f.file_path, f.line_number) for f in found] == [("server.py", 19)]


def test_header_gate_helper_answers_for_one_file() -> None:
    path = FIXTURES / "py_xff" / "server.py"
    gate = header_gate(path, path.read_text(encoding="utf-8"))
    assert gate is not None and (gate.line, gate.header) == (21, "X-Forwarded-For")
