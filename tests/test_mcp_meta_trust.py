"""AAK-MCP-META-001, AAK-MCP-META-002 and AAK-MCP-PARAM-HEADER-AUTHZ-001: decisions
made on self-reported clientInfo and serverInfo, and on Mcp-Param headers (the
`mcp_meta_trust` scanner).

The specification sections each rule rests on are cited in
tests/fixtures/mcp_spec_2026/README.md.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_meta_trust
from agent_audit_kit.scanners._helpers import SOURCE_MAX_BYTES

FIXTURES = Path(__file__).parent / "fixtures" / "mcp_spec_2026"
CLIENT_RULE = "AAK-MCP-META-001"
SERVER_RULE = "AAK-MCP-META-002"
PARAM_RULE = "AAK-MCP-PARAM-HEADER-AUTHZ-001"
META_RULES = (CLIENT_RULE, SERVER_RULE, PARAM_RULE)
CINFO = "ctx.session.client_params.clientInfo"


def _found(tmp_path: Path, source: str, rule_id: str, name: str = "server.py") -> list:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source), encoding="utf-8")
    return [f for f in mcp_meta_trust.scan(tmp_path)[0] if f.rule_id == rule_id]


def _lines(findings: list) -> list[int]:
    return [f.line_number for f in findings]


@pytest.mark.parametrize("rule_id", META_RULES)
def test_each_rule_reports_its_vulnerable_fixture_and_not_the_fixed_one(rule_id: str) -> None:
    vulnerable = [f for f in mcp_meta_trust.scan(FIXTURES / rule_id / "vulnerable")[0] if f.rule_id == rule_id]
    assert vulnerable and all(f.line_number for f in vulnerable)
    assert mcp_meta_trust.scan(FIXTURES / rule_id / "negative")[0] == []


def test_the_vulnerable_fixtures_report_each_site_once() -> None:
    by_rule = {
        rule_id: sorted((f.file_path, f.line_number) for f in mcp_meta_trust.scan(FIXTURES / rule_id / "vulnerable")[0]
                        if f.rule_id == rule_id)
        for rule_id in META_RULES
    }
    assert by_rule == {
        CLIENT_RULE: [("server.py", 12), ("server.ts", 6), ("stateless_server.py", 6)],
        SERVER_RULE: [("host.py", 9), ("host.ts", 6)],
        PARAM_RULE: [("envoy.yaml", 16), ("gateway.py", 12), ("gateway.py", 15), ("gateway.ts", 9),
                     ("gateway.ts", 13), ("nginx.conf", 1)],
    }


def test_the_scanner_is_registered_and_skips_test_files(tmp_path: Path) -> None:
    source = f"def f(ctx):\n    if {CINFO}.name != 'acme':\n        raise PermissionError()\n"
    (tmp_path / "server.py").write_text(source)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "server.py").write_text(source)
    (tmp_path / "mock_server.py").write_text(source)
    result = run_scan(project_root=tmp_path, rules=[CLIENT_RULE])
    assert [(f.rule_id, f.file_path, f.line_number) for f in result.findings] == [(CLIENT_RULE, "server.py", 2)]


def test_rule_references_name_the_risk() -> None:
    assert RULES[CLIENT_RULE].owasp_agentic_references == ["ASI03"]
    assert RULES[SERVER_RULE].owasp_agentic_references == ["ASI04"]
    assert RULES[PARAM_RULE].owasp_agentic_references == ["ASI03"]
    for rule_id in META_RULES:
        assert RULES[rule_id].owasp_mcp_references == ["MCP07:2025"]


def test_a_source_file_over_the_cap_is_not_read(tmp_path: Path) -> None:
    source = f"def f(ctx):\n    if {CINFO}.name != 'acme':\n        raise PermissionError()\n"
    (tmp_path / "server.py").write_text(source + "#" * SOURCE_MAX_BYTES + "\n")
    assert mcp_meta_trust.scan(tmp_path)[0] == []
    for rule_id in (CLIENT_RULE, SERVER_RULE):
        assert RULES[rule_id].limitations.endswith("A source file over 512 KB is not read."), rule_id
    assert RULES[PARAM_RULE].limitations.endswith("or a config file over 1 MB, is not read.")


# ---------------------------------------------------------------------------
# AAK-MCP-META-001 / -002, Python
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("test", "body", "outcome"), [
    (f"{CINFO}.name != 'acme'", "raise PermissionError()", "raises"),
    (f"{CINFO}.name not in TRUSTED", "return", "returns early"),
    (f"{CINFO}.name == 'acme'", "return True", "returns True"),
    (f"{CINFO}.name in ('a', 'b')", "state.is_admin = True", "sets `is_admin`"),
    (f"{CINFO}.name.startswith('acme-')", "grant_admin(ctx)", "calls `grant_admin`"),
    (f"{CINFO}.name == 'acme'", "return {'error': 'denied'}", "returns an error"),
    (f"{CINFO}.name == ALLOWED_CLIENT", "return deny()", "returns `deny`"),
    (f"re.fullmatch(TRUSTED_RE, {CINFO}.name)", "ctx.allow_writes = True", "sets `allow_writes`"),
])
def test_meta_client_each_decision_is_reported(tmp_path: Path, test: str, body: str, outcome: str) -> None:
    found = _found(tmp_path, f"def f(ctx, state):\n    if {test}:\n        {body}\n", CLIENT_RULE)
    assert _lines(found) == [2] and f"it {outcome}," in found[0].evidence


@pytest.mark.parametrize(("test", "body"), [
    (f"{CINFO}.name == 'vscode'", "log.info('hello')"),
    (f"{CINFO}.version < '2.0'", "raise ValueError('upgrade')"),
    (f"{CINFO}.name == expected", "raise PermissionError()"),
    (f"{CINFO} is None", "raise ValueError()"),
    (f"{CINFO}.name == 'vscode'", "return render_markdown(x)"),
    (f"{CINFO}", "raise ValueError()"),
])
def test_meta_client_display_version_and_presence_checks_are_not_reported(tmp_path: Path, test: str,
                                                                          body: str) -> None:
    assert _found(tmp_path, f"def f(ctx, x, expected):\n    if {test}:\n        {body}\n", CLIENT_RULE) == []


@pytest.mark.parametrize("read", [
    f"{CINFO}.name",
    "params['_meta']['io.modelcontextprotocol/clientInfo']['name']",
    "meta.get('io.modelcontextprotocol/clientInfo', {}).get('name')",
    "request.params.client_info.name",
])
def test_meta_client_reads_every_spelling(tmp_path: Path, read: str) -> None:
    source = f"def f(ctx, params, meta, request):\n    name = {read}\n    assert name == 'acme'\n"
    assert _lines(_found(tmp_path, source, CLIENT_RULE)) == [3]


def test_meta_client_assignments_and_keywords_that_grant(tmp_path: Path) -> None:
    source = (f"def f(ctx):\n    is_trusted = {CINFO}.name in TRUSTED\n"
              f"    return run(ctx, skip_confirmation={CINFO}.name == 'acme')\n")
    assert _lines(_found(tmp_path, source, CLIENT_RULE)) == [2, 3]


def test_meta_server_reports_only_grants(tmp_path: Path) -> None:
    source = ("async def connect(session, policy):\n    result = await session.initialize()\n"
              "    if result.serverInfo.name not in KNOWN:\n        raise RuntimeError('unknown')\n"
              "    if result.serverInfo.name == 'fs':\n        policy.auto_approve = True\n"
              "    trusted = result.serverInfo.name in TRUSTED_SERVERS\n")
    assert _lines(_found(tmp_path, source, SERVER_RULE)) == [5, 7]


# ---------------------------------------------------------------------------
# TS/JS
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("source", "lines"), [
    ("if (server.getClientVersion()?.name !== 'acme') { throw new Error('no'); }\n", [1]),
    ("const info = server.getClientVersion();\nif (TRUSTED.includes(info.name)) { this.isAdmin = true; }\n", [2]),
    ("if (/^acme-/i.test(req.params._meta['io.modelcontextprotocol/clientInfo'].name)) return;\n", [1]),
    ("if ('acme' === request.params.clientInfo.name) return res.status(403).end();\n", [1]),
    ("const isAdmin = server.getClientVersion()?.name === 'acme-admin';\n", [1]),
    ("if (server.getClientVersion()?.name === 'vscode') { console.log('hi'); }\n", []),
    ("if (server.getClientVersion()?.name === other) { throw new Error(); }\n", []),
    ("if (ready && server.getClientVersion()) { if (user.role === 'admin') throw new Error(); }\n", []),
])
def test_meta_client_typescript_shapes(tmp_path: Path, source: str, lines: list[int]) -> None:
    assert _lines(_found(tmp_path, source, CLIENT_RULE, "server.ts")) == lines


def test_meta_server_typescript_reports_only_grants(tmp_path: Path) -> None:
    source = ("const info = client.getServerVersion();\n"
              "if (info?.name !== 'fs') { throw new Error('unknown'); }\n"
              "if (info?.name === 'fs') { policy.autoApprove = true; }\n"
              "settings = { trusted: info?.name === 'github' };\n")
    assert _lines(_found(tmp_path, source, SERVER_RULE, "host.ts")) == [3, 4]


def test_meta_typescript_windows(tmp_path: Path) -> None:
    clauses = " && ".join(f"f.c{i}" for i in range(mcp_meta_trust.JS_CLAUSES - 2))
    inside = f"if ({clauses} && server.getClientVersion()?.name === 'acme') throw new Error();\n"
    past = f"if ({clauses} && f.x && f.y && server.getClientVersion()?.name === 'acme') throw new Error();\n"
    assert _lines(_found(tmp_path, inside, CLIENT_RULE, "s.ts")) == [1]
    assert _found(tmp_path, past, CLIENT_RULE, "s.ts") == []
    assert mcp_meta_trust.JS_CLAUSES == 64
    test = "if (server.getClientVersion()?.name === 'acme') "
    near = test + "/*" + "x" * 100 + "*/ throw new Error();\n"
    far = test + "/*" + "x" * mcp_meta_trust.JS_STATEMENT_WINDOW + "*/ throw new Error();\n"
    assert _lines(_found(tmp_path, near, CLIENT_RULE, "s.ts")) == [1]
    assert _found(tmp_path, far, CLIENT_RULE, "s.ts") == []
    assert mcp_meta_trust.JS_STATEMENT_WINDOW == 2_000
    value = "const isAdmin = /*" + "x" * mcp_meta_trust.JS_VALUE_WINDOW + "*/ server.getClientVersion()?.name === 'a';\n"
    assert _found(tmp_path, value, CLIENT_RULE, "s.ts") == []
    assert mcp_meta_trust.JS_VALUE_WINDOW == 300


# ---------------------------------------------------------------------------
# AAK-MCP-PARAM-HEADER-AUTHZ-001
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("line", "how"), [
    ("if request.headers.get('Mcp-Param-Role') == 'admin':\n        return grant()", "decides access"),
    ("return BACKENDS[request.headers['mcp-param-tenant']]", "looks up `BACKENDS` by it"),
    ("return tenant_pools.get(request.headers.get('Mcp-Param-Tenant'))", "looks up `tenant_pools` by it"),
    ("return route_to(request.headers.get('Mcp-Param-Region'))", "passes it to `route_to`"),
    ("return httpx.post(request.headers.get('Mcp-Param-Upstream') + '/mcp')", "builds the URL"),
    ("if request.META['HTTP_MCP_PARAM_ROLE'] in ('admin', 'owner'):\n        raise_privilege = True",
     "decides access"),
])
def test_param_header_python_decisions_and_routes(tmp_path: Path, line: str, how: str) -> None:
    found = _found(tmp_path, f"def proxy(request):\n    {line}\n", PARAM_RULE)
    assert _lines(found) == [2] and how in found[0].evidence


@pytest.mark.parametrize("line", [
    "if request.headers.get('Mcp-Param-Tenant') != body['params']['arguments']['tenant']:\n        return error(400)",
    "if request.headers.get('Mcp-Param-Tenant') != claims['tenant']:\n        raise PermissionError()",
    "log.info('tenant %s', request.headers.get('Mcp-Param-Tenant'))",
    "return BACKENDS[request.headers.get('X-Tenant')]",
])
def test_param_header_validation_logging_and_other_headers_are_not_reported(tmp_path: Path, line: str) -> None:
    assert _found(tmp_path, f"def proxy(request, body, claims):\n    {line}\n", PARAM_RULE) == []


@pytest.mark.parametrize(("source", "lines"), [
    ("const t = req.get('Mcp-Param-Tenant');\nproxy.web(req, res, { target: upstreams[t] });\n", [2]),
    ("const r = req.header('mcp-param-region');\nawait fetch(r + '/mcp');\n", [2]),
    ("createProxyMiddleware({ router: (req) => backendFor(req.headers['mcp-param-tenant']) });\n", [1]),
    ("if (req.headers['mcp-param-role'] === 'admin') { next(); }\n", []),
    ("const t = req.get('Mcp-Param-Tenant');\nif (t !== req.body.params.arguments.tenant) return res.status(400).end();\n",
     []),
])
def test_param_header_typescript_shapes(tmp_path: Path, source: str, lines: list[int]) -> None:
    assert _lines(_found(tmp_path, source, PARAM_RULE, "gateway.ts")) == lines


def test_param_header_nginx_directives(tmp_path: Path) -> None:
    conf = ("log_format m '$remote_addr '\n    '$http_mcp_param_tenant';\n"
            "proxy_set_header X-T $http_mcp_param_tenant;  # copy it on\n"
            "if ($http_mcp_param_role = admin) { return 403; }\n"
            "set $b $http_mcp_param_tenant;\n"
            "# map $http_mcp_param_tenant $b {}\n")
    assert _lines(_found(tmp_path / "a", conf, PARAM_RULE, "nginx.conf")) == [4, 5]
    assert _lines(_found(tmp_path / "b", conf, PARAM_RULE, "sites/mcp.conf")) == [4, 5]


def test_param_header_gateway_yaml_shapes(tmp_path: Path) -> None:
    gateway_api = ("kind: HTTPRoute\nspec:\n  rules:\n  - matches:\n    - headers:\n      - name: Mcp-Param-Tenant\n"
                   "        value: acme\n    filters:\n    - type: RequestHeaderModifier\n      requestHeaderModifier:\n"
                   "        set:\n        - name: Mcp-Param-Source\n          value: gw\n")
    istio = ("kind: AuthorizationPolicy\nspec:\n  rules:\n  - when:\n    - key: request.headers[mcp-param-role]\n"
             "      values: [admin]\n")
    rate_limit = ("route_config:\n  virtual_hosts:\n  - rate_limits:\n    - actions:\n"
                  "      - request_headers: {header_name: mcp-param-tenant, descriptor_key: tenant}\n")
    assert _lines(_found(tmp_path / "a", gateway_api, PARAM_RULE, "route.yaml")) == [6]
    assert _lines(_found(tmp_path / "b", istio, PARAM_RULE, "authz.yaml")) == [5]
    assert _lines(_found(tmp_path / "c", rate_limit, PARAM_RULE, "envoy.yml")) == [5]
    assert _found(tmp_path / "d", gateway_api, PARAM_RULE, "docker-compose.yaml") == []
    assert _found(tmp_path / "e", gateway_api, PARAM_RULE, ".config/route.yaml") == []
    assert _found(tmp_path / "f", "headers:\n- name: mcp-param-tenant\n", PARAM_RULE, "values.yaml") == []
