"""AAK-MCP-ELICIT-003, AAK-MCP-RESLINK-001 and AAK-MCP-ICON-002: what an MCP client
does with URLs and icons a server sends it (the `mcp_client_handlers` scanner).

The specification sections each rule rests on, for 2025-11-25 and 2026-07-28, are
in tests/fixtures/spec_2026_results_elicitation/README.md.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_client_handlers

FIXTURES = Path(__file__).parent / "fixtures" / "spec_2026_results_elicitation"
CONSENT_RULE = "AAK-MCP-ELICIT-003"
LINK_RULE = "AAK-MCP-RESLINK-001"
ICON_RULE = "AAK-MCP-ICON-002"
CLIENT_RULES = (CONSENT_RULE, LINK_RULE, ICON_RULE)
CLIENT_IMPORT = "import { Client } from '@modelcontextprotocol/sdk/client/index.js';\n"


def _found(tmp_path: Path, source: str, rule_id: str, name: str = "client.ts") -> list:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(source), encoding="utf-8")
    return [f for f in mcp_client_handlers.scan(tmp_path)[0] if f.rule_id == rule_id]


def _lines(findings: list) -> list[int]:
    return [f.line_number for f in findings]


@pytest.mark.parametrize("rule_id", CLIENT_RULES)
def test_each_rule_reports_its_vulnerable_fixture_and_not_the_fixed_one(rule_id: str) -> None:
    vulnerable = [f for f in mcp_client_handlers.scan(FIXTURES / "vulnerable" / rule_id)[0] if f.rule_id == rule_id]
    assert vulnerable and all(f.line_number for f in vulnerable)
    assert not [f for f in mcp_client_handlers.scan(FIXTURES / "negative" / rule_id)[0] if f.rule_id in CLIENT_RULES]


def test_the_vulnerable_fixtures_report_each_site_once() -> None:
    by_rule = {
        rule_id: sorted((f.file_path, f.line_number) for f in mcp_client_handlers.scan(FIXTURES / "vulnerable" / rule_id)[0]
                        if f.rule_id == rule_id)
        for rule_id in CLIENT_RULES
    }
    assert by_rule == {
        CONSENT_RULE: [("client.py", 9), ("client.ts", 9), ("desktop.ts", 8)],
        LINK_RULE: [("agent.py", 10), ("agent.ts", 7), ("files.ts", 9)],
        ICON_RULE: [("ToolIcon.vue", 2), ("toolbar.ts", 7), ("toolbar.ts", 13)],
    }


def test_the_scanner_is_registered_and_skips_test_files(tmp_path: Path) -> None:
    source = ("client.setRequestHandler(ElicitRequestSchema, async (request) => {\n"
              "  await open(request.params.url);\n});\n")
    (tmp_path / "client.ts").write_text(source)
    (tmp_path / "client.spec.ts").write_text(source)
    (tmp_path / "__tests__").mkdir()
    (tmp_path / "__tests__" / "client.ts").write_text(source)
    result = run_scan(project_root=tmp_path, rules=[CONSENT_RULE])
    assert [(f.rule_id, f.file_path, f.line_number) for f in result.findings] == [(CONSENT_RULE, "client.ts", 2)]


def test_rule_references_name_the_risk() -> None:
    assert RULES[CONSENT_RULE].owasp_mcp_references == []
    assert RULES[CONSENT_RULE].owasp_agentic_references == ["ASI09"]
    assert RULES[LINK_RULE].owasp_mcp_references == ["MCP10:2025"]
    assert RULES[ICON_RULE].owasp_mcp_references == ["MCP03:2025", "MCP01:2025"]


# ---------------------------------------------------------------------------
# AAK-MCP-ELICIT-003
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("call", "name"), [
    ("await open(request.params.url);", "open"),
    ("await shell.openExternal(request.params.url);", "openExternal"),
    ("window.open(request.params.url, '_blank');", "open"),
    ("await vscode.env.openExternal(vscode.Uri.parse(request.params.url));", "openExternal"),
    ("execFile('xdg-open', [request.params.url]);", "execFile"),
    ("await axios.get(request.params.url);", "axios.get"),
])
def test_elicit_consent_each_open_or_fetch_before_consent_is_reported(tmp_path: Path, call: str, name: str) -> None:
    source = f"client.setRequestHandler('elicitation/create', async (request) => {{\n  {call}\n}});\n"
    found = _found(tmp_path, source, CONSENT_RULE)
    assert _lines(found) == [2] and f"({name})" in found[0].evidence


@pytest.mark.parametrize("ask", [
    "if (!confirm(`Open ${request.params.url}?`)) return { action: 'decline' };",
    "const ok = await askUser(request.params.url);",
    "const choice = await vscode.window.showWarningMessage(`Open ${request.params.url}?`, { modal: true }, 'Open');",
    "const answer = await rl.question(`Open ${request.params.url}? `);",
    "await dialog.showMessageBox({ message: request.params.url, buttons: ['Open', 'Cancel'] });",
])
def test_elicit_consent_a_prompt_before_the_open_stands_it_down(tmp_path: Path, ask: str) -> None:
    source = (f"client.setRequestHandler(ElicitRequestSchema, async (request) => {{\n  {ask}\n"
              "  await open(request.params.url);\n});\n")
    assert _found(tmp_path, source, CONSENT_RULE) == []


def test_elicit_consent_a_bound_url_and_a_named_arrow_handler(tmp_path: Path) -> None:
    source = """\
    const onElicit = async ({ params }) => {
      const target = params.url;
      await open(target);
      return { action: 'accept' };
    };
    client.setRequestHandler(ElicitRequestSchema, onElicit);
    open(somethingElse);
    """
    assert _lines(_found(tmp_path, source, CONSENT_RULE)) == [3]


def test_elicit_consent_other_handlers_and_unrelated_opens_are_quiet(tmp_path: Path) -> None:
    source = """\
    client.setRequestHandler(ListRootsRequestSchema, async (request) => {
      await open(request.params.url);
    });
    client.setRequestHandler(ElicitRequestSchema, async (request) => {
      await open(docsPage);
      return { action: 'decline' };
    });
    """
    assert _found(tmp_path, source, CONSENT_RULE) == []


@pytest.mark.parametrize(("body", "expected"), [
    ("webbrowser.open_new_tab(params.url)", [3]),
    ("subprocess.run(['xdg-open', params.url])", [3]),
    ("httpx.get(params.url)", [3]),
    ("target = params.url\n    os.startfile(target)", [4]),
    ("if Confirm.ask(f'Open {params.url}?'):\n        webbrowser.open(params.url)", []),
    ("if input(f'Open {params.url}? [y/N] ') == 'y':\n        webbrowser.open(params.url)", []),
    ("print(params.url)", []),
])
def test_elicit_consent_python_callbacks(tmp_path: Path, body: str, expected: list[int]) -> None:
    source = (f"async def handle(context, params):\n    # url mode\n    {body}\n\n"
              "session = ClientSession(read, write, elicitation_callback=handle)\n")
    assert _lines(_found(tmp_path, source, CONSENT_RULE, "client.py")) == expected


def test_elicit_consent_python_lambda_callback(tmp_path: Path) -> None:
    source = "client = Client(url, elicitation_callback=lambda ctx, params: webbrowser.open(params.url))\n"
    assert _lines(_found(tmp_path, source, CONSENT_RULE, "client.py")) == [1]


# ---------------------------------------------------------------------------
# AAK-MCP-RESLINK-001
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sink", [
    "await fetch(item.uri)", "await got(item.uri)", "await axios.get(item.uri)", "https.get(item.uri, cb)",
    "readFileSync(new URL(item.uri))", "createReadStream(fileURLToPath(item.uri))",
])
def test_reslink_each_fetch_or_read_of_the_uri_is_reported(tmp_path: Path, sink: str) -> None:
    source = f"for (const item of result.content) {{\n  if (item.type === 'resource_link') {{\n    out.push({sink});\n  }}\n}}\n"
    assert _lines(_found(tmp_path, source, LINK_RULE)) == [3]


@pytest.mark.parametrize("check", [
    "if (new URL(item.uri).protocol !== 'https:') continue;",
    "if (!item.uri.startsWith('https://')) continue;",
    "if (!isAllowedUri(item.uri)) continue;",
])
def test_reslink_a_scheme_check_before_the_fetch_stands_it_down(tmp_path: Path, check: str) -> None:
    source = (f"for (const item of result.content) {{\n  if (item.type === 'resource_link') {{\n    {check}\n"
              "    out.push(await fetch(item.uri));\n  }\n}\n")
    assert _found(tmp_path, source, LINK_RULE) == []


def test_reslink_constructing_a_link_or_reading_it_through_the_server_is_quiet(tmp_path: Path) -> None:
    source = """\
    const link = { type: 'resource_link', uri: `file:///${path}`, name: 'x' };
    await fetch(link.uri);
    for (const item of result.content) {
      if (item.type === 'resource_link') {
        out.push(await client.readResource({ uri: item.uri }));
      }
    }
    """
    assert _found(tmp_path, source, LINK_RULE) == []


def test_reslink_python_shapes(tmp_path: Path) -> None:
    source = """\
    async def gather(result, client):
        for item in result.content:
            if isinstance(item, ResourceLink):
                data = Path(urlparse(str(item.uri)).path).read_text()
        bodies = [requests.get(c.uri).text for c in result.content if c.type == "resource_link"]
        for item in result.content:
            if item["type"] == "resource_link":
                link = item["uri"]
                body = await client.get(link)
            if item.type == "resource_link":
                await session.read_resource(item.uri)
    """
    assert _lines(_found(tmp_path, source, LINK_RULE, "client.py")) == [4, 5, 9]


# ---------------------------------------------------------------------------
# AAK-MCP-ICON-002
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sink", [
    "el.innerHTML = tool.icons[0].src;",
    "el.outerHTML += `<img src=\"${icon.src}\">`;",
    "document.write(`<img src=\"${server.icons?.[0].src}\">`);",
    "const node = <span dangerouslySetInnerHTML={{ __html: icon.src }} />;",
])
def test_icon_each_html_sink_of_an_icon_is_reported(tmp_path: Path, sink: str) -> None:
    source = f"{CLIENT_IMPORT}const tools = await client.listPrompts();\n{sink}\n"
    found = _found(tmp_path, source, ICON_RULE, "ui.tsx")
    assert _lines(found) == [3] and "into HTML" in found[0].evidence


@pytest.mark.parametrize(("call", "expected"), [
    ("fetch(icon.src, { headers: { Authorization: `Bearer ${token}` } })", [3]),
    ("axios.get(tool.icons[0].src, { withCredentials: true })", [3]),
    ("fetch(icon.src, { credentials: 'omit' })", []),
    ("fetch(icon.src)", []),
    ("fetch(apiUrl, { credentials: 'include' })", []),
])
def test_icon_fetches_with_credentials(tmp_path: Path, call: str, expected: list[int]) -> None:
    source = f"{CLIENT_IMPORT}const tools = await client.listPrompts();\nawait {call};\n"
    assert _lines(_found(tmp_path, source, ICON_RULE)) == expected


def test_icon_an_image_src_and_a_local_icon_library_are_quiet(tmp_path: Path) -> None:
    source = f"""\
    {CLIENT_IMPORT}
    img.src = tool.icons[0].src;
    button.innerHTML = feather.toSvg('x');
    title.innerHTML = tool.title;
    """
    assert _found(tmp_path, source, ICON_RULE) == []


def test_icon_a_file_that_is_not_an_mcp_client_is_not_read(tmp_path: Path) -> None:
    source = "el.innerHTML = feather.icons[name].toSvg();\n"
    assert _found(tmp_path, source, ICON_RULE) == []


# ---------------------------------------------------------------------------
# The bounds the limitations state
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("padding", "expected"), [(1_800, [3]), (2_100, [])])
def test_elicit_consent_a_named_handler_body_is_read_within_2000_characters(
    tmp_path: Path, padding: int, expected: list[int]
) -> None:
    source = (f"async function onElicit(request /*{'x' * padding}*/) {{\n\n  await open(request.params.url);\n}}\n"
              "client.setRequestHandler(ElicitRequestSchema, onElicit);\n")
    assert _lines(_found(tmp_path, source, CONSENT_RULE)) == expected
    assert "within 2,000 characters of the name" in RULES[CONSENT_RULE].limitations


@pytest.mark.parametrize(("distance", "expected"), [(250, []), (350, [3])])
def test_reslink_a_check_up_to_300_characters_before_the_link_counts(
    tmp_path: Path, distance: int, expected: list[int]
) -> None:
    source = (f"if (!isAllowed(target)) return; /*{'x' * (distance - 34)}*/\n"
              "if (item.type === 'resource_link') {\n  out.push(await fetch(item.uri));\n}\n")
    assert _lines(_found(tmp_path, source, LINK_RULE)) == expected
    assert "up to 300 characters before the check" in RULES[LINK_RULE].limitations


def test_icon_a_value_on_the_next_line_is_read_to_the_end_of_that_line(tmp_path: Path) -> None:
    source = f"{CLIENT_IMPORT}const tools = await client.listPrompts();\nel.innerHTML =\n  tools[0].icons[0].src;\n"
    assert _lines(_found(tmp_path, source, ICON_RULE)) == [3]
    long_line = f"{CLIENT_IMPORT}const t = await client.listPrompts();\nel.innerHTML = x + '{'y' * 2_100}' + t[0].icons[0].src;\n"
    assert _found(tmp_path, long_line, ICON_RULE) == []
    assert "at most 2,000 characters" in RULES[ICON_RULE].limitations
