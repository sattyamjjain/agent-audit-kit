"""AAK-MCP-CACHE-SCOPE-001, AAK-MCP-ELICIT-001 and AAK-MCP-ELICIT-002: what an MCP
server puts in its cacheable results and elicitation requests
(the `mcp_server_results` scanner).

The specification sections each rule rests on, for 2025-11-25 and 2026-07-28, are
in tests/fixtures/spec_2026_results_elicitation/README.md.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_server_results
from agent_audit_kit.scanners._helpers import SOURCE_MAX_BYTES

FIXTURES = Path(__file__).parent / "fixtures" / "spec_2026_results_elicitation"
CACHE_RULE = "AAK-MCP-CACHE-SCOPE-001"
FORM_RULE = "AAK-MCP-ELICIT-001"
URL_RULE = "AAK-MCP-ELICIT-002"
SERVER_RULES = (CACHE_RULE, FORM_RULE, URL_RULE)


def _found(tmp_path: Path, source: str, rule_id: str, name: str = "server.py") -> list:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source), encoding="utf-8")
    return [f for f in mcp_server_results.scan(tmp_path)[0] if f.rule_id == rule_id]


def _lines(findings: list) -> list[int]:
    return [f.line_number for f in findings]


@pytest.mark.parametrize("rule_id", SERVER_RULES)
def test_each_rule_reports_its_vulnerable_fixture_and_not_the_fixed_one(rule_id: str) -> None:
    vulnerable = [f for f in mcp_server_results.scan(FIXTURES / "vulnerable" / rule_id)[0] if f.rule_id == rule_id]
    assert vulnerable and all(f.line_number for f in vulnerable)
    assert not [f for f in mcp_server_results.scan(FIXTURES / "negative" / rule_id)[0] if f.rule_id in SERVER_RULES]


def test_the_vulnerable_fixtures_report_each_site_once() -> None:
    by_rule = {
        rule_id: sorted((f.file_path, f.line_number) for f in mcp_server_results.scan(FIXTURES / "vulnerable" / rule_id)[0]
                        if f.rule_id == rule_id)
        for rule_id in SERVER_RULES
    }
    assert by_rule == {
        CACHE_RULE: [("inbox.ts", 8), ("notes_server.py", 7), ("per_caller.ts", 7), ("tables_server.py", 13)],
        FORM_RULE: [("billing.ts", 13), ("deploy_server.py", 17), ("lowlevel_server.py", 2)],
        URL_RULE: [("connect.ts", 9), ("connect.ts", 18), ("pay_server.py", 11), ("pay_server.py", 22)],
    }


def test_the_scanner_is_registered_and_skips_test_files(tmp_path: Path) -> None:
    source = "def f(ctx):\n    return ctx.elicit_url('m', 'http://pay.example.com/x', 'id')\n"
    (tmp_path / "server.py").write_text(source)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "server.py").write_text(source)
    (tmp_path / "server.test.ts").write_text("elicitInput({ mode: 'url', message: 'm', url: 'http://a.example/x' });\n")
    result = run_scan(project_root=tmp_path, rules=[URL_RULE])
    assert [(f.rule_id, f.file_path, f.line_number) for f in result.findings] == [(URL_RULE, "server.py", 2)]


def test_a_source_file_over_the_cap_is_not_read(tmp_path: Path) -> None:
    source = "def f(ctx):\n    return ctx.elicit_url('m', 'http://pay.example.com/x', 'id')\n"
    (tmp_path / "server.py").write_text(source + "#" * SOURCE_MAX_BYTES + "\n")
    assert mcp_server_results.scan(tmp_path) == ([], set())
    assert RULES[URL_RULE].limitations.endswith("A source file over 512 KB is not read.")


@pytest.mark.parametrize("rule_id", (*SERVER_RULES,))
def test_rule_references_name_the_risk(rule_id: str) -> None:
    rule = RULES[rule_id]
    expected_mcp = {CACHE_RULE: ["MCP10:2025"], FORM_RULE: ["MCP01:2025"], URL_RULE: ["MCP01:2025"]}[rule_id]
    assert rule.owasp_mcp_references == expected_mcp
    assert rule.owasp_agentic_references


# ---------------------------------------------------------------------------
# AAK-MCP-CACHE-SCOPE-001
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("read", [
    "get_access_token()",
    "get_current_user()",
    "ctx.request_context.request.user",
    "req.auth",
    "ctx.auth_info",
    "request.headers.get('Authorization')",
    "request.headers['authorization']",
])
def test_cache_scope_each_caller_read_ties_a_public_result_to_the_caller(tmp_path: Path, read: str) -> None:
    source = f"""\
    async def read_resource(ctx, params):
        who = {read}
        return ReadResourceResult(contents=load(who), cache_scope="public")
    """
    assert _lines(_found(tmp_path, source, CACHE_RULE)) == [3]


def test_cache_scope_a_result_dict_marked_public_is_reported(tmp_path: Path) -> None:
    source = """\
    async def list_tools(ctx, params):
        token = get_access_token()
        return {"tools": tools_for(token), "ttlMs": 1000, "cacheScope": "public"}
    """
    assert _lines(_found(tmp_path, source, CACHE_RULE)) == [3]


def test_cache_scope_a_public_result_that_reads_no_caller_is_quiet(tmp_path: Path) -> None:
    source = """\
    async def list_tools(ctx, params):
        return ListToolsResult(tools=TOOLS, cache_scope="public")

    def scopes(permissions):
        return permissions.grant(scope="public")
    """
    assert _found(tmp_path, source, CACHE_RULE) == []


@pytest.mark.parametrize(("register", "method"), [
    ("@server.list_tools()\nasync def handler(ctx, params):", "tools/list"),
    ("@server.list_prompts()\nasync def handler(ctx, params):", "prompts/list"),
    ("@mcp.resource('notes://{id}')\ndef handler(id):", "resources/read"),
])
def test_cache_scope_a_public_server_hint_is_reported_beside_a_caller_reading_handler(
    tmp_path: Path, register: str, method: str
) -> None:
    source = (f"server = mcp = MCPServer('n', cache_hints={{{method!r}: CacheHint(ttl_ms=1, scope='public')}})\n\n"
              f"{register}\n    return load(get_access_token())\n")
    found = _found(tmp_path, source, CACHE_RULE)
    assert _lines(found) == [1]
    assert method in found[0].evidence and "handler" in found[0].evidence


def test_cache_scope_a_handler_with_its_own_scope_overrides_the_hint(tmp_path: Path) -> None:
    source = """\
    server = Server("t", cache_hints={"tools/list": CacheHint(scope="public")}, on_list_tools=list_tools)

    async def list_tools(ctx, params):
        token = get_access_token()
        return ListToolsResult(tools=tools_for(token), cache_scope="private")
    """
    assert _found(tmp_path, source, CACHE_RULE) == []


def test_cache_scope_a_public_hint_on_a_server_built_per_caller_is_reported(tmp_path: Path) -> None:
    source = """\
    def build_server():
        token = get_access_token()
        return MCPServer("ops", cache_hints={"tools/list": {"scope": "public"}})
    """
    found = _found(tmp_path, source, CACHE_RULE)
    assert _lines(found) == [3] and "built inside `build_server`" in found[0].evidence


@pytest.mark.parametrize("handler", [
    "server.setRequestHandler(ListToolsRequestSchema, async (req, extra) => {\n"
    "  const who = extra.authInfo;\n  return { tools: toolsFor(who), cacheScope: 'public' };\n});",
    "server.setRequestHandler('resources/read', async (req, extra) => {\n"
    "  const who = extra.authInfo;\n  return { contents: load(who), \"cacheScope\": \"public\" };\n});",
    "server.resource('inbox', 'mail://inbox', async (uri, extra) => {\n"
    "  const who = req.user;\n  return { contents: load(who), cacheScope: `public` };\n});",
])
def test_cache_scope_ts_handlers_that_read_the_caller_and_return_public(tmp_path: Path, handler: str) -> None:
    assert _lines(_found(tmp_path, handler + "\n", CACHE_RULE, "server.ts")) == [3]


def test_cache_scope_ts_a_handler_of_another_method_is_not_judged(tmp_path: Path) -> None:
    source = ("server.setRequestHandler(CallToolRequestSchema, async (req, extra) => {\n"
              "  return { content: load(extra.authInfo), cacheScope: 'public' };\n});\n"
              "// cacheScope: 'public' with authInfo in a comment\n")
    assert _found(tmp_path, source, CACHE_RULE, "server.ts") == []


def test_cache_scope_ts_a_server_wide_hint_beside_a_caller_reading_handler(tmp_path: Path) -> None:
    source = textwrap.dedent("""\
    const server = new McpServer(info, {
      cacheHints: { 'resources/read': { ttlMs: 60_000, cacheScope: 'public' } },
    });
    server.registerResource('inbox', 'mail://inbox', {}, async (uri, ctx) => {
      return { contents: load(ctx.http?.authInfo) };
    });
    """)
    found = _found(tmp_path, source, CACHE_RULE, "server.ts")
    assert _lines(found) == [2] and "its handler at line 4" in found[0].evidence


# ---------------------------------------------------------------------------
# AAK-MCP-ELICIT-001
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field", [
    "password", "db_password", "Passphrase", "client_secret", "api_key", "openaiApiKey", "access_token",
    "private_key", "card_number", "cvv", "ssn", "otp", "mfa_code",
])
def test_elicit_form_each_secret_field_name_is_reported(tmp_path: Path, field: str) -> None:
    source = f"""\
    async def ask(session):
        await session.elicit_form("Sign in", {{"type": "object", "properties": {{"{field}": {{"type": "string"}}}}}})
    """
    found = _found(tmp_path, source, FORM_RULE)
    assert _lines(found) == [2] and field in found[0].evidence


@pytest.mark.parametrize("field", ["name", "email", "max_tokens", "tokens_used", "date", "username"])
def test_elicit_form_fields_that_are_not_secrets_are_quiet(tmp_path: Path, field: str) -> None:
    source = f"""\
    async def ask(session):
        await session.elicit_form("Details", {{"type": "object", "properties": {{"{field}": {{"type": "string"}}}}}})
    """
    assert _found(tmp_path, source, FORM_RULE) == []


def test_elicit_form_a_password_format_and_a_secret_type_are_reported(tmp_path: Path) -> None:
    source = """\
    from pydantic import BaseModel, SecretStr

    class Login(BaseModel):
        user: str
        word: SecretStr

    async def ask(ctx, session):
        await ctx.elicit("Sign in", Login)
        await session.elicit_form("Unlock", requested_schema={"properties": {"pin": {"type": "string", "format": "password"}}})
        await ctx.elicit(message="Sign in", response_type=Login)
    """
    found = _found(tmp_path, source, FORM_RULE)
    assert _lines(found) == [8, 9, 10]
    assert "SecretStr" in found[0].evidence and "format password" in found[1].evidence


def test_elicit_form_a_raw_request_dict_in_url_mode_is_not_a_form(tmp_path: Path) -> None:
    source = """\
    REQUEST = {"mode": "url", "requestedSchema": {"properties": {"password": {}}}}
    FORM = {"message": "m", "requestedSchema": {"properties": {"api_key": {}}}}
    """
    assert _lines(_found(tmp_path, source, FORM_RULE)) == [2]


def test_elicit_form_ts_quoted_keys_and_the_password_format(tmp_path: Path) -> None:
    source = textwrap.dedent("""\
    elicitInput({ message: 'm', requestedSchema: { properties: { 'x-api-key': { type: 'string' } } } });
    elicitInput({ message: 'm', requestedSchema: { properties: { pin: { type: 'string', format: "password" } } } });
    elicitInput({ message: 'm', requestedSchema: { properties: { name: { type: 'string', title: 'token' } }, required: ['token'] } });
    """)
    assert _lines(_found(tmp_path, source, FORM_RULE, "server.ts")) == [1, 2]


# ---------------------------------------------------------------------------
# AAK-MCP-ELICIT-002
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("skeleton", "names", "expected"), [
    ("https://a.example/connect?elicitationId=\x00", ["elicitation_id"], []),
    ("https://a.example/cb?code=abc", [], ["a `code` query parameter"]),
    ("https://a.example/x?state=1&API-Key=\x00", ["k"], ["a `API-Key` query parameter"]),
    ("http://localhost:8080/setup", [], []),
    ("http://127.1/setup", [], []),
    ("http://\x00/setup", ["host"], []),
    ("HTTP://pay.example.com/", [], ["plain http to a remote host (HTTP://pay.example.com)"]),
    ("https://a.example/u/\x00", ["user_jwt"], ["the value of `user_jwt` interpolated into it"]),
])
def test_elicit_url_problems(skeleton: str, names: list[str], expected: list[str]) -> None:
    assert mcp_server_results.url_problems(skeleton, names) == expected


def test_elicit_url_python_shapes(tmp_path: Path) -> None:
    source = """\
    async def tool(ctx, session, token):
        await ctx.elicit_url(message="m", url="https://a.example/x?signature=" + sign(token), elicitation_id="i")
        await session.elicit_url("m", "https://a.example/x?state=ok", "i")
        params = ElicitRequestURLParams(message="m", url="http://pay.example.com/x", elicitationId="i")
        link = f"https://a.example/x?sid={token}"
        await ctx.elicit_url("m", link, "i")
        await ctx.elicit_url("m", settings.URL, "i")
        return {"mode": "url", "url": "https://a.example/?password=x"}
    """
    assert _lines(_found(tmp_path, source, URL_RULE)) == [2, 4, 6, 8]


def test_elicit_url_ts_a_name_bound_to_a_literal_is_followed(tmp_path: Path) -> None:
    source = textwrap.dedent("""\
    const target = `https://pay.example.com/approve?sig=${grant}`;
    server.server.elicitInput({ mode: 'url', message: 'Approve', url: target, elicitationId: 'p' });
    server.server.elicitInput({ mode: 'form', message: 'x', url: 'http://pay.example.com/' });
    """)
    found = _found(tmp_path, source, URL_RULE, "server.ts")
    assert _lines(found) == [2] and "`sig` query parameter" in found[0].evidence
