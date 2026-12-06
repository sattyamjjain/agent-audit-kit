"""AAK-OAUTH-CIMD-001/002/003 and AAK-MCP-EMA-001/002: client ID metadata documents
and enterprise-managed authorization (the `mcp_auth_2026` scanner).

The specification sections each rule rests on are cited in
tests/fixtures/mcp_spec_2026/README.md.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_auth_2026
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, SOURCE_MAX_BYTES

FIXTURES = Path(__file__).parent / "fixtures" / "mcp_spec_2026"
FETCH_RULE = "AAK-OAUTH-CIMD-001"
CHECKS_RULE = "AAK-OAUTH-CIMD-002"
DOCUMENT_RULE = "AAK-OAUTH-CIMD-003"
VERIFY_RULE = "AAK-MCP-EMA-001"
AUDIENCE_RULE = "AAK-MCP-EMA-002"
AUTH_RULES = (FETCH_RULE, CHECKS_RULE, DOCUMENT_RULE, VERIFY_RULE, AUDIENCE_RULE)
AS_HEAD = "import httpx\nAS_METADATA = {'client_id_metadata_document_supported': True}\n"
EMA_HEAD = "import jwt\nJWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer'\nID_JAG = 'oauth-id-jag+jwt'\n"


def _found(tmp_path: Path, source: str, rule_id: str, name: str = "server.py") -> list:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source), encoding="utf-8")
    return [f for f in mcp_auth_2026.scan(tmp_path)[0] if f.rule_id == rule_id]


def _lines(findings: list) -> list[int]:
    return [f.line_number for f in findings]


@pytest.mark.parametrize("rule_id", AUTH_RULES)
def test_each_rule_reports_its_vulnerable_fixture_and_not_the_fixed_one(rule_id: str) -> None:
    vulnerable = [f for f in mcp_auth_2026.scan(FIXTURES / rule_id / "vulnerable")[0] if f.rule_id == rule_id]
    assert vulnerable and all(f.line_number for f in vulnerable)
    assert mcp_auth_2026.scan(FIXTURES / rule_id / "negative")[0] == []


def test_the_vulnerable_fixtures_report_each_site_once() -> None:
    by_rule = {
        rule_id: sorted((f.file_path, f.line_number) for f in mcp_auth_2026.scan(FIXTURES / rule_id / "vulnerable")[0]
                        if f.rule_id == rule_id)
        for rule_id in AUTH_RULES
    }
    assert by_rule == {
        FETCH_RULE: [("authorize.ts", 8), ("authorize_server.py", 12)],
        CHECKS_RULE: [("authorize.ts", 9), ("authorize_server.py", 14)],
        DOCUMENT_RULE: [("client-metadata.json", 2), ("public/oauth/client.json", 3)],
        VERIFY_RULE: [("assertion.mjs", 5), ("grant_endpoint.py", 12), ("grant_endpoint.py", 17), ("token.ts", 8)],
        AUDIENCE_RULE: [("exchange.ts", 6), ("exchange.ts", 16), ("idp_exchange.py", 8)],
    }


def test_the_scanner_is_registered_and_skips_test_files(tmp_path: Path) -> None:
    source = AS_HEAD + "def authorize_request(client_id):\n    return httpx.get(client_id)\n"
    (tmp_path / "server.py").write_text(source)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "server.py").write_text(source)
    (tmp_path / "test_server.py").write_text(source)
    result = run_scan(project_root=tmp_path, rules=[FETCH_RULE])
    assert [(f.rule_id, f.file_path, f.line_number) for f in result.findings] == [(FETCH_RULE, "server.py", 4)]


def test_rule_references_name_the_risk() -> None:
    for rule_id in AUTH_RULES:
        assert RULES[rule_id].owasp_mcp_references == ["MCP07:2025"], rule_id
        assert RULES[rule_id].owasp_agentic_references == ["ASI03"], rule_id


def test_a_source_file_over_the_cap_is_not_read(tmp_path: Path) -> None:
    source = AS_HEAD + "def authorize_request(client_id):\n    return httpx.get(client_id)\n"
    (tmp_path / "server.py").write_text(source + "#" * SOURCE_MAX_BYTES + "\n")
    assert mcp_auth_2026.scan(tmp_path)[0] == []
    for rule_id in (FETCH_RULE, CHECKS_RULE, VERIFY_RULE, AUDIENCE_RULE):
        assert RULES[rule_id].limitations.endswith("A source file over 512 KB is not read."), rule_id


def test_a_document_over_the_cap_is_not_read(tmp_path: Path) -> None:
    doc = {"client_id": "http://app.example.com", "client_name": "x", "redirect_uris": [], "pad": "x" * CONFIG_MAX_BYTES}
    (tmp_path / "client.json").write_text(json.dumps(doc))
    assert mcp_auth_2026.scan(tmp_path)[0] == []
    assert RULES[DOCUMENT_RULE].limitations.endswith("A file over 1 MB is not read.")


# ---------------------------------------------------------------------------
# AAK-OAUTH-CIMD-001
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("read", [
    "client_id = request.query_params['client_id']",
    "client_id = request.args.get('client_id')",
    "client_id = str(form.client_id).strip()",
    "client_id = params['client_id']",
])
def test_cimd_fetch_follows_the_client_id_from_the_request(tmp_path: Path, read: str) -> None:
    source = AS_HEAD + f"def authorize_request(request, form, params):\n    {read}\n    return httpx.get(client_id).json()\n"
    found = _found(tmp_path, source, FETCH_RULE)
    assert _lines(found) == [5] and "(httpx.get)" in found[0].evidence


@pytest.mark.parametrize("guard", [
    "if not is_allowed_client_host(urlparse(client_id).hostname): raise ValueError()",
    "if ipaddress.ip_address(socket.gethostbyname(urlparse(client_id).hostname)).is_private: raise ValueError()",
    "if urlparse(client_id).hostname not in ALLOWED_CLIENT_DOMAINS: raise ValueError()",
    "validate_client_url(client_id)",
    "ensure_ssrf_safe(client_id)",
])
def test_cimd_fetch_a_check_before_the_fetch_stands_it_down(tmp_path: Path, guard: str) -> None:
    source = AS_HEAD + f"def authorize_request(client_id):\n    {guard}\n    return httpx.get(client_id).json()\n"
    assert _found(tmp_path, source, FETCH_RULE) == []


def test_cimd_fetch_a_check_after_the_fetch_does_not_count(tmp_path: Path) -> None:
    source = AS_HEAD + ("def authorize_request(client_id):\n    doc = httpx.get(client_id).json()\n"
                        "    if not is_safe_url(client_id):\n        raise ValueError()\n    return doc\n")
    assert _lines(_found(tmp_path, source, FETCH_RULE)) == [4]


@pytest.mark.parametrize("url", [
    "f'https://auth.example.com/authorization?client_id={client_id}'",
    "AUTHORIZE_URL + '?client_id=' + client_id",
    "f'{settings.base}/clients/{client_id}'",
    "'https://registry.example.com/{}'.format(client_id)",
])
def test_cimd_fetch_a_client_id_that_does_not_start_the_url_is_not_a_document_fetch(tmp_path: Path, url: str) -> None:
    source = AS_HEAD + f"def authorize_request(client_id):\n    return httpx.get({url})\n"
    assert _found(tmp_path, source, FETCH_RULE) == []


def test_cimd_fetch_a_file_with_no_authorization_server_marker_is_not_read(tmp_path: Path) -> None:
    assert _found(tmp_path, "import httpx\ndef load(client_id):\n    return httpx.get(client_id)\n", FETCH_RULE) == []


def test_cimd_fetch_ts_bindings_and_the_guard_window(tmp_path: Path) -> None:
    source = ("app.get('/authorization', async (req, res) => {\n"
              "  const { client_id: clientId } = req.query;\n"
              "  const url = new URL(String(clientId));\n"
              "  const doc = await fetch(url);\n"
              "});\n")
    assert _lines(_found(tmp_path, source, FETCH_RULE, "a.ts")) == [4]
    near = "app.get('/authorization', async (req, res) => {\n  if (!isAllowedHost(req.query.client_id)) return;\n"
    far = near + "  // " + "x" * mcp_auth_2026.JS_GUARD_WINDOW + "\n"
    tail = "  await fetch(req.query.client_id);\n});\n"
    assert _found(tmp_path, near + tail, FETCH_RULE, "a.ts") == []
    assert _lines(_found(tmp_path, far + tail, FETCH_RULE, "a.ts")) == [4]
    assert mcp_auth_2026.JS_GUARD_WINDOW == 2_000


def test_cimd_fetch_a_binding_is_read_up_to_its_window(tmp_path: Path) -> None:
    window = mcp_auth_2026.JS_BINDING_WINDOW
    within = "// authorize\nconst url = req" + ".p" * ((window - 40) // 2) + ".client_id;\nfetch(url);\n"
    beyond = "// authorize\nconst url = req" + ".p" * ((window + 20) // 2) + ".client_id;\nfetch(url);\n"
    assert _lines(_found(tmp_path, within, FETCH_RULE, "a.ts")) == [3]
    assert _found(tmp_path, beyond, FETCH_RULE, "a.ts") == []
    assert mcp_auth_2026.JS_BINDING_WINDOW == 300


# ---------------------------------------------------------------------------
# AAK-OAUTH-CIMD-002
# ---------------------------------------------------------------------------

_GUARDED_FETCH = (AS_HEAD + "def authorize_request(client_id, redirect_uri):\n    if not is_safe_url(client_id): raise ValueError()\n"
                  "    doc = httpx.get(client_id).json()\n")


def test_cimd_checks_names_each_missing_check(tmp_path: Path) -> None:
    found = _found(tmp_path, _GUARDED_FETCH + "    return doc['client_name'] + redirect_uri\n", CHECKS_RULE)
    assert _lines(found) == [5]
    assert "client_id with the URL" in found[0].evidence and "redirect_uris" in found[0].evidence
    compared = _GUARDED_FETCH + "    assert doc['client_id'] == client_id\n    return doc['client_name'] + redirect_uri\n"
    found = _found(tmp_path, compared, CHECKS_RULE)
    assert _lines(found) == [5] and "client_id with the URL" not in found[0].evidence


def test_cimd_checks_the_redirect_check_is_asked_only_where_a_redirect_uri_is_read(tmp_path: Path) -> None:
    source = (AS_HEAD + "def token(client_id):\n    if not is_safe_url(client_id): raise ValueError()\n"
              "    doc = httpx.get(client_id).json()\n    if doc['client_id'] != client_id: raise ValueError()\n"
              "    return doc['jwks_uri']\n")
    assert _found(tmp_path, source, CHECKS_RULE) == []


def test_cimd_checks_a_function_that_returns_the_document_is_not_judged(tmp_path: Path) -> None:
    source = (AS_HEAD + "async def load(client_id):\n    if not is_safe_url(client_id): raise ValueError()\n"
              "    response = await httpx.AsyncClient().get(client_id)\n    return response.json()\n")
    assert _found(tmp_path, source, CHECKS_RULE) == []


def test_cimd_checks_ts_window(tmp_path: Path) -> None:
    head = ("app.get('/authorization', async (req, res) => {\n  const clientId = req.query.client_id;\n"
            "  if (!isSafeUrl(clientId)) return;\n  const doc = await (await fetch(clientId)).json();\n")
    check = "  if (doc.client_id !== clientId) return;\n"
    pad = "  // " + "x" * mcp_auth_2026.JS_CHECK_WINDOW + "\n"
    assert _found(tmp_path, head + check + "});\n", CHECKS_RULE, "a.ts") == []
    assert _lines(_found(tmp_path, head + pad + check + "});\n", CHECKS_RULE, "a.ts")) == [4]
    assert mcp_auth_2026.JS_CHECK_WINDOW == 3_000


# ---------------------------------------------------------------------------
# AAK-OAUTH-CIMD-003
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("client_id", "uris", "problem"), [
    ("https://app.example.com", ["https://app.example.com/cb"], "has no path"),
    ("https://app.example.com/", ["https://app.example.com/cb"], "has no path"),
    ("http://app.example.com/c.json", ["https://app.example.com/cb"], "is not an https URL"),
    ("app", ["https://app.example.com/cb"], "is not an https URL"),
    ("https://app.example.com/c.json", ["http://app.example.com/cb"], "plain http to a remote host"),
    ("https://app.example.com/c.json", ["https://*.example.com/cb"], "holds a wildcard"),
])
def test_cimd_document_each_problem(tmp_path: Path, client_id: str, uris: list[str], problem: str) -> None:
    doc = {"client_id": client_id, "client_name": "x", "redirect_uris": uris}
    found = _found(tmp_path, json.dumps(doc, indent=2), DOCUMENT_RULE, "client.json")
    assert len(found) == 1 and problem in found[0].evidence


def test_cimd_document_loopback_http_and_other_json_are_fine(tmp_path: Path) -> None:
    doc = {"client_id": "https://app.example.com/c.json", "client_name": "x",
           "redirect_uris": ["http://127.0.0.1:3000/cb", "http://localhost/cb", "http://[::1]:8080/cb", "com.example:/cb"]}
    assert _found(tmp_path, json.dumps(doc), DOCUMENT_RULE, "client.json") == []
    partial = {"client_id": "http://x", "redirect_uris": ["http://evil.example/cb"]}
    assert _found(tmp_path, json.dumps(partial), DOCUMENT_RULE, "client.json") == []


def test_cimd_document_lists_three_problems_and_counts_the_rest(tmp_path: Path) -> None:
    doc = {"client_id": "http://a", "client_name": "x", "redirect_uris": [f"http://h{i}.example/cb" for i in range(5)]}
    found = _found(tmp_path, json.dumps(doc), DOCUMENT_RULE, "client.json")
    assert len(found) == 1 and found[0].evidence.endswith("and 3 more")


# ---------------------------------------------------------------------------
# AAK-MCP-EMA-001
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("call", "what"), [
    ("jwt.decode(a, k, algorithms=['RS256'], options={'verify_aud': False})", "verify_aud off"),
    ("jwt.decode(a, options={'verify_signature': False})", "verify_signature off"),
    ("jwt.decode(a, k, verify=False)", "verify=False"),
    ("jwt.decode(a, k, algorithms=['none', 'RS256'])", "`none` algorithm"),
    ("jose.jwt.get_unverified_claims(a)", "get_unverified_claims"),
])
def test_ema_verify_each_unverified_python_decode(tmp_path: Path, call: str, what: str) -> None:
    found = _found(tmp_path, EMA_HEAD + f"def exchange(a, k):\n    return {call}\n", VERIFY_RULE)
    assert _lines(found) == [5] and what in found[0].evidence


def test_ema_verify_a_verified_decode_and_an_unrelated_file_are_not_reported(tmp_path: Path) -> None:
    verified = EMA_HEAD + "def exchange(a, k):\n    return jwt.decode(a, k, algorithms=['RS256'], audience=ISS)\n"
    assert _found(tmp_path, verified, VERIFY_RULE) == []
    unrelated = "import jwt\ndef f(a):\n    return jwt.decode(a, options={'verify_signature': False})\n"
    assert _found(tmp_path, unrelated, VERIFY_RULE) == []


_TS_EMA_HEAD = "const GRANT = 'urn:ietf:params:oauth:grant-type:jwt-bearer'; // id-jag\n"


@pytest.mark.parametrize(("source", "lines"), [
    ("import jwt from 'jsonwebtoken';\njwt.verify(a, key);\n", [3]),
    ("import jwt from 'jsonwebtoken';\njwt.verify(a, key, (err, claims) => done(claims));\n", [3]),
    ("import jwt from 'jsonwebtoken';\njwt.verify(a, key, { algorithms: ['none'], audience: 'x' });\n", [3]),
    ("import jwt from 'jsonwebtoken';\njwt.verify(a, key, { audience: 'https://as.example' });\n", []),
    ("import jwt from 'jsonwebtoken';\njwt.verify(a, key, { ...base });\n", []),
    ("const jwt = require('jsonwebtoken');\nconst c = jwt.decode(a);\n", [3]),
    ("import * as jose from 'jose';\nconst c = jose.decodeJwt(a);\n", [3]),
    ("import { decodeJwt, jwtVerify } from 'jose';\nconst h = decodeJwt(a);\nawait jwtVerify(a, ks, { audience: 'x' });\n", []),
    ("import { jwtVerify } from 'jose';\nawait jwtVerify(a, ks, { issuer: 'x' });\n", [3]),
    ("import { decode } from 'some-other-jwt';\nconst c = decode(a);\n", []),
])
def test_ema_verify_typescript_shapes(tmp_path: Path, source: str, lines: list[int]) -> None:
    assert _lines(_found(tmp_path, _TS_EMA_HEAD + source, VERIFY_RULE, "token.ts")) == lines


# ---------------------------------------------------------------------------
# AAK-MCP-EMA-002
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("body", "lines"), [
    ("{'requested_token_type': 'urn:ietf:params:oauth:token-type:id-jag'}", [2]),
    ("dict(requested_token_type=ID_JAG_TYPE, subject_token=t)", [2]),
    ("{'requested_token_type': ID_JAG, 'audience': issuer}", []),
    ("{'requested_token_type': 'urn:ietf:params:oauth:token-type:access_token'}", []),
    ("{**base, 'requested_token_type': ID_JAG}", []),
])
def test_ema_audience_python_bodies(tmp_path: Path, body: str, lines: list[int]) -> None:
    assert _lines(_found(tmp_path, f"def f(t, issuer, base):\n    return {body}\n", AUDIENCE_RULE)) == lines


def test_ema_audience_an_item_assignment_counts_the_function_audience(tmp_path: Path) -> None:
    without = "def f(t):\n    data = {}\n    data['requested_token_type'] = ID_JAG\n    return data\n"
    with_audience = "def f(t, iss):\n    data = {'audience': iss}\n    data['requested_token_type'] = ID_JAG\n    return data\n"
    assert _lines(_found(tmp_path, without, AUDIENCE_RULE)) == [3]
    assert _found(tmp_path, with_audience, AUDIENCE_RULE) == []


def test_ema_audience_an_append_counts_an_audience_within_the_window(tmp_path: Path) -> None:
    head = "const f = new URLSearchParams();\nf.append('requested_token_type', ID_JAG);\n"
    near = head + "f.append('audience', issuer);\n"
    far = head + "// " + "x" * mcp_auth_2026.JS_CHECK_WINDOW + "\nf.append('audience', issuer);\n"
    assert _found(tmp_path, near, AUDIENCE_RULE, "a.ts") == []
    assert _lines(_found(tmp_path, far, AUDIENCE_RULE, "a.ts")) == [2]
