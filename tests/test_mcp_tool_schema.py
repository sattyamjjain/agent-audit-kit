"""AAK-MCP-SCHEMA-001 to -003 and AAK-MCP-ICON-001: MCP tool schemas and icons.

Each rule fires on every file of its `vulnerable/` fixture (Python, TS/JS, MCP
config and saved JSON) and on none of `negative/`; the unit tests pin each reader
and each judgement the rules' text states.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.scanners import mcp_tool_schema
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES, SOURCE_MAX_BYTES
from agent_audit_kit.scanners.mcp_tool_schema import (
    BOUNDS_RULE,
    HEADER_RULE,
    ICON_RULE,
    REF_RULE,
    check_definitions,
    check_server_info,
    icon_problem,
    scan,
    schema_problems,
)

FIXTURES = Path(__file__).parent / "fixtures" / "mcp_spec_2026"
RULES = (REF_RULE, HEADER_RULE, BOUNDS_RULE, ICON_RULE)
TS_HEAD = 'import { McpServer } from "@modelcontextprotocol/server";\n'


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))  # exact bytes: the cap test counts them
    return root


def _config(tools: list[dict]) -> str:
    return json.dumps({"mcpServers": {"s": {"command": "node", "args": ["s.js"], "tools": tools}}}, indent=2)


def _ids(findings: list) -> list[str]:
    return [f.rule_id for f in findings]


# ---------------------------------------------------------------------------
# The fixtures, through the engine
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", RULES)
def test_every_vulnerable_file_fires_and_no_negative_one_does(rule_id: str) -> None:
    vulnerable = FIXTURES / rule_id / "vulnerable"
    hits = [f for f in run_scan(project_root=vulnerable, rules=[rule_id]).findings if f.rule_id == rule_id]
    files = sorted(p.name for p in vulnerable.iterdir())
    assert sorted({f.file_path for f in hits}) == files
    assert all(f.line_number for f in hits), [f.evidence for f in hits if not f.line_number]
    negative = FIXTURES / rule_id / "negative"
    assert [f for f in run_scan(project_root=negative, rules=[rule_id]).findings if f.rule_id == rule_id] == []


def test_findings_name_the_server_tool_and_place() -> None:
    findings, files = scan(FIXTURES / REF_RULE / "vulnerable")
    by_file = {f.file_path: f for f in findings}
    assert by_file[".mcp.json"].evidence == (
        "Server 'weather', tool 'lookup': inputSchema `$ref` at /properties/city points at "
        "'https://schemas.example.com/city.json', a network URI a client would fetch"
    )
    assert by_file[".mcp.json"].line_number == 16
    assert by_file["server.py"].evidence.startswith("Tool('lookup'): inputSchema `$ref` at /properties/city")
    assert by_file["server.ts"].evidence.startswith("tool 'lookup': inputSchema `$dynamicRef`")
    assert "resolved against the network `$id` 'https://schemas.example.com/root.json'" in by_file["tools.json"].evidence
    assert files == {".mcp.json", "server.py", "server.ts", "tools.json"}


# ---------------------------------------------------------------------------
# AAK-MCP-SCHEMA-001
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("schema", "reported"), [
    ({"$ref": "https://s.example/a.json"}, True),
    ({"$ref": "HTTP://s.example/a.json"}, True),
    ({"$dynamicRef": "http://s.example/a.json#meta"}, True),
    ({"$ref": "//s.example/a.json"}, True),
    ({"$id": "https://s.example/root.json", "properties": {"a": {"$ref": "a.json"}}}, True),
    ({"$id": "https://s.example/root.json", "properties": {"a": {"$ref": "#/$defs/a"}}}, False),
    ({"$ref": "#/$defs/a", "$defs": {"a": {"type": "string"}}}, False),
    ({"$ref": "file:///etc/passwd"}, False),
    ({"$ref": "urn:example:a"}, False),
    ({"$id": "urn:example:root", "properties": {"a": {"$ref": "a.json"}}}, False),
    ({"$schema": "https://json-schema.org/draft/2020-12/schema"}, False),
    ({"examples": [{"$ref": "https://s.example/a.json"}]}, False),
    ({"const": {"$ref": "https://s.example/a.json"}}, False),
])
def test_a_ref_is_reported_when_it_resolves_to_a_network_uri(schema: dict, reported: bool) -> None:
    assert any(p.rule_id == REF_RULE for p in schema_problems("inputSchema", schema)) is reported


def test_refs_are_found_under_every_applicator() -> None:
    ref = {"$ref": "https://s.example/x.json"}
    schema = {
        "properties": {"a": ref}, "patternProperties": {"^b": dict(ref)}, "items": dict(ref),
        "prefixItems": [dict(ref)], "anyOf": [dict(ref)], "oneOf": [dict(ref)], "allOf": [dict(ref)],
        "not": dict(ref), "if": dict(ref), "then": dict(ref), "else": dict(ref), "$defs": {"d": dict(ref)},
        "definitions": {"e": dict(ref)}, "additionalProperties": dict(ref), "dependentSchemas": {"f": dict(ref)},
        "contains": dict(ref), "propertyNames": dict(ref), "unevaluatedProperties": dict(ref),
    }
    assert len([p for p in schema_problems("inputSchema", schema) if p.rule_id == REF_RULE]) == 18


def test_the_evidence_shows_the_last_six_steps_of_a_deep_location() -> None:
    node: dict = {"$ref": "https://s.example/x.json"}
    for i in range(8):
        node = {"properties": {f"p{i}": node}}
    (problem,) = [p for p in schema_problems("inputSchema", node) if p.rule_id == REF_RULE]
    assert "at .../properties/p5/properties/p4/properties/p3/properties/p2/properties/p1/properties/p0 " in (
        problem.message)


def test_the_root_location_is_named() -> None:
    (problem,) = schema_problems("outputSchema", {"$ref": "https://s.example/x.json"})
    assert problem.message.startswith("outputSchema `$ref` at the root points at")


# ---------------------------------------------------------------------------
# AAK-MCP-SCHEMA-002
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "extra", "reported"), [
    ("password", {}, True),
    ("apiKey", {}, True),
    ("api_key", {}, True),
    ("private_key", {}, True),
    ("access_token", {}, True),
    ("Authorization", {}, True),
    ("clientCredentials", {}, True),
    ("email", {}, True),
    ("phoneNumber", {}, True),
    ("ssn", {}, True),
    ("k", {"description": "The caller's API key"}, True),
    ("k", {"description": "Their e-mail address"}, True),
    ("k", {"x-mcp-header": "Api-Key"}, True),
    ("region", {}, False),
    ("tenant", {}, False),
    ("page_token", {"description": "The pagination token"}, False),
    ("nextToken", {}, False),
    ("max_tokens", {"description": "How many tokens to generate"}, False),
    ("value", {"description": "The value to send"}, False),
])
def test_a_mirrored_parameter_is_judged_by_its_name_description_and_header(
    name: str, extra: dict, reported: bool,
) -> None:
    sub = {"type": "string", "x-mcp-header": extra.pop("x-mcp-header", name.title()), **extra}
    problems = schema_problems("inputSchema", {"type": "object", "properties": {name: sub}})
    assert any(p.rule_id == HEADER_RULE for p in problems) is reported


def test_a_sensitive_parameter_without_x_mcp_header_is_not_reported() -> None:
    assert schema_problems("inputSchema", {"properties": {"password": {"type": "string"}}}) == []


def test_a_header_on_a_nested_property_is_read() -> None:
    schema = {"properties": {"auth": {"type": "object", "properties": {"secret": {"x-mcp-header": "S"}}}}}
    (problem,) = schema_problems("inputSchema", schema)
    assert problem.rule_id == HEADER_RULE and "`Mcp-Param-S`" in problem.message


def test_the_pydantic_field_on_a_class_field_is_read(tmp_path: Path) -> None:
    _write(tmp_path, {"m.py": (
        "from pydantic import BaseModel, Field\n\nclass Args(BaseModel):\n"
        "    email: str = Field(json_schema_extra={'x-mcp-header': 'Email'})\n"
        "    region: str = Field(json_schema_extra={'x-mcp-header': 'Region'})\n"
    )})
    (finding,) = scan(tmp_path)[0]
    assert finding.rule_id == HEADER_RULE and finding.line_number == 4
    assert "parameter 'email'" in finding.evidence


def test_an_sdk_option_that_does_not_write_the_key_is_not_read(tmp_path: Path) -> None:
    """The limitation's second sentence: a header set by an option of another name."""
    _write(tmp_path, {"m.py": (
        "from typing import Annotated\nfrom mcp.server.fastmcp import FastMCP\nfrom mcp.server import Header\n"
        "mcp = FastMCP('s')\n\n@mcp.tool()\ndef f(api_key: Annotated[str, Header('Key')]) -> str:\n    return ''\n"
    )})
    assert scan(tmp_path)[0] == []


# ---------------------------------------------------------------------------
# AAK-MCP-SCHEMA-003
# ---------------------------------------------------------------------------


def _chain(levels: int) -> dict:
    node: dict = {"type": "string"}
    for _ in range(levels):
        node = {"type": "array", "items": node}
    return node


@pytest.mark.parametrize(("levels", "reported"), [(mcp_tool_schema.MAX_DEPTH, False),
                                                    (mcp_tool_schema.MAX_DEPTH + 1, True)])
def test_depth_is_reported_only_past_the_bound(levels: int, reported: bool) -> None:
    assert any(p.rule_id == BOUNDS_RULE for p in schema_problems("inputSchema", _chain(levels))) is reported


@pytest.mark.parametrize(("count", "reported"), [(mcp_tool_schema.MAX_SUBSCHEMAS, False),
                                                   (mcp_tool_schema.MAX_SUBSCHEMAS + 1, True)])
def test_composed_subschemas_are_reported_only_past_the_bound(count: int, reported: bool) -> None:
    half = count // 2
    schema = {"anyOf": [{"const": i} for i in range(half)],
              "$defs": {f"d{i}": {"const": i} for i in range(count - half)}}
    assert any(p.rule_id == BOUNDS_RULE for p in schema_problems("inputSchema", schema)) is reported


def test_properties_and_items_do_not_count_as_composition() -> None:
    schema = {"properties": {f"p{i}": {"type": "string"} for i in range(2000)}}
    assert schema_problems("inputSchema", schema) == []


def test_a_subschema_reached_twice_counts_once() -> None:
    """A YAML alias makes one object two subschemas: it is walked and counted once."""
    shared = {"anyOf": [{"const": i} for i in range(600)]}
    schema = {"oneOf": [shared, shared]}
    assert schema_problems("inputSchema", schema) == []
    looped: dict = {"type": "object"}
    looped["properties"] = {"self": looped}
    assert schema_problems("inputSchema", looped) == []


def test_both_bounds_are_named_in_one_finding() -> None:
    schema = _chain(40)
    schema["anyOf"] = [{"const": i} for i in range(1200)]
    (problem,) = schema_problems("inputSchema", schema)
    assert "nests subschemas 40 levels deep (AAK's bound: 32) and holds 1,200 subschemas" in problem.message


# ---------------------------------------------------------------------------
# AAK-MCP-ICON-001
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("src", "problem"), [
    ("javascript:alert(1)", "the `javascript:` scheme"),
    ("  JavaScript:alert(1)", "the `javascript:` scheme"),
    ("java\tscript:alert(1)", "the `javascript:` scheme"),
    ("\x01javascript:alert(1)", "the `javascript:` scheme"),
    ("file:///etc/passwd", "the `file:` scheme"),
    ("ftp://x.example/i.png", "the `ftp:` scheme"),
    ("ws://x.example/i", "the `ws:` scheme"),
    ("wss://x.example/i", "the `wss:` scheme"),
    ("vbscript:msgbox", "the `vbscript:` scheme"),
    ("C:\\icons\\i.png", "a local file path"),
    ("http://icons.example.com/i.png", "plain http to a remote host"),
    ("http://localhost:8080/i.png", None),
    ("http://127.0.0.1/i.png", None),
    ("https://icons.example.com/i.png", None),
    ("icons/i.png", None),
    ("data:image/png;base64,iVBORw0KGgo=", None),
    ("data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg'><circle r='4'/></svg>", None),
    ("data:image/svg+xml,<svg><script>alert(1)</script></svg>", "an SVG data URI holding a <script> element"),
    ("data:image/svg+xml,%3Csvg%3E%3Cscript%3Ea()%3C/script%3E%3C/svg%3E",
     "an SVG data URI holding a <script> element"),
    ("data:image/svg+xml;base64,PHN2Zz48Zm9yZWlnbk9iamVjdD48L2ZvcmVpZ25PYmplY3Q+PC9zdmc+",
     "an SVG data URI holding a <foreignObject> element"),
    ("data:image/svg+xml,<svg onload='a()'/>", "an SVG data URI with an event-handler attribute"),
    ("data:image/svg+xml;base64,!!!", None),
    ("data:text/plain,<script>", None),
])
def test_an_icon_src_is_judged_as_a_client_reads_it(src: str, problem: str | None) -> None:
    assert icon_problem(src) == problem


def test_prompt_resource_and_server_icons_are_read(tmp_path: Path) -> None:
    card = {
        "serverInfo": {"name": "w", "version": "1", "icons": [{"src": "file:///a.png"}]},
        "icons": [{"src": "ftp://x.example/b.png"}],
        "prompts": [{"name": "p", "icons": [{"src": "javascript:c"}]}],
        "resources": [{"uri": "file:///r", "name": "r", "icons": [{"src": "ws://x.example/d"}]}],
        "signature": "s",
    }
    _write(tmp_path, {"server-card.json": json.dumps(card, indent=2)})
    evidence = sorted(f.evidence for f in scan(tmp_path)[0])
    assert evidence == [
        "Server 'w' (server card), prompt 'p': icon src 'javascript:c' uses the `javascript:` scheme",
        "Server 'w' (server card), resource 'r': icon src 'ws://x.example/d' uses the `ws:` scheme",
        "Server 'w' (server card): icon src 'file:///a.png' uses the `file:` scheme",
        "Server 'w' (server card): icon src 'ftp://x.example/b.png' uses the `ftp:` scheme",
    ]


def test_a_registry_server_json_has_its_icons_read(tmp_path: Path) -> None:
    server_json = {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": "io.example/weather", "version": "1.0.0",
        "icons": [{"src": "javascript:a"}],
        "packages": [{"registryType": "npm", "identifier": "weather-mcp", "version": "1.0.0",
                      "transport": {"type": "stdio"}}],
    }
    _write(tmp_path, {"server.json": json.dumps(server_json, indent=2)})
    (finding,) = scan(tmp_path)[0]
    assert finding.rule_id == ICON_RULE and finding.line_number == 7
    assert finding.evidence.startswith("Server 'io.example/weather': icon src 'javascript:a'")


def test_python_icon_dicts_and_calls_are_read(tmp_path: Path) -> None:
    _write(tmp_path, {"s.py": (
        "from mcp.server.fastmcp import FastMCP\nfrom mcp.types import Icon\n\n"
        "mcp = FastMCP('s', icons=[{'src': 'javascript:a'}, Icon(src='https://ok.example/i.png'), Icon(src=SRC)])\n"
        "\n@mcp.tool(icons=[Icon(src='ftp://x.example/i')])\ndef f() -> str:\n    return ''\n"
    )})
    findings = scan(tmp_path)[0]
    assert [(f.line_number, f.evidence) for f in findings] == [
        (4, "FastMCP('s'): icon src 'javascript:a' uses the `javascript:` scheme"),
        (6, "tool(...): icon src 'ftp://x.example/i' uses the `ftp:` scheme"),
    ]


# ---------------------------------------------------------------------------
# Readers
# ---------------------------------------------------------------------------


def test_a_ts_literal_is_read_through_quotes_comments_escapes_and_trailing_casts(tmp_path: Path) -> None:
    _write(tmp_path, {"s.ts": TS_HEAD + (
        "// inputSchema: { $ref: 'https://in.a.comment/' }\n"
        "const note = 'inputSchema: { $ref: \"https://in.a.string/\" }';\n"
        "server.registerTool('t', {\n"
        "  \"inputSchema\": { properties: { a: { '$ref': 'https://quoted.example/a.json' } } } as const,\n"
        "  icons: [{ src: '\\u006aavascript:a' }, { src: `ws://${host}/i` }, { src: `wss://fixed.example/i` }],\n"
        "});\n"
    )})
    findings = scan(tmp_path)[0]
    assert [(f.rule_id, f.line_number) for f in findings] == [(REF_RULE, 5), (ICON_RULE, 6), (ICON_RULE, 6)]
    assert "'javascript:a'" in findings[1].evidence and "wss://fixed.example/i" in findings[2].evidence


def test_a_schema_held_in_a_variable_is_not_read(tmp_path: Path) -> None:
    _write(tmp_path, {"s.ts": TS_HEAD + (
        "const schema = { $ref: 'https://s.example/a.json' };\n"
        "server.registerTool('t', { inputSchema: schema });\n"
    ), "s.py": (
        "from mcp import types\nSCHEMA = {'$ref': 'https://s.example/a.json'}\n"
        "T = types.Tool(name='t', inputSchema=SCHEMA)\n"
    )})
    assert scan(tmp_path)[0] == []


def test_saved_list_responses_initialize_answers_and_live_snapshots_are_read(tmp_path: Path) -> None:
    bad = {"name": "t", "inputSchema": {"$ref": "https://s.example/a.json"}}
    _write(tmp_path, {
        "captures/tools-list.json": json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"tools": [bad]}}),
        "captures/initialize.json": json.dumps({"jsonrpc": "2.0", "id": 0, "result": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "serverInfo": {"name": "w", "version": "1", "icons": [{"src": "javascript:a"}]}}}),
        "live.json": json.dumps({"schemaVersion": "live-v1", "tool": {"name": "agent-audit-kit", "version": "x"},
                                 "servers": [{"name": "w", "tools": [bad], "prompts": [], "resources": [],
                                              "serverInfo": None}]}),
        "unrelated.json": json.dumps({"tools": [bad]}),
    })
    found = {(f.file_path, f.rule_id) for f in scan(tmp_path)[0]}
    assert found == {("captures/tools-list.json", REF_RULE), ("captures/initialize.json", ICON_RULE),
                     ("live.json", REF_RULE)}


def test_test_files_mocks_and_skipped_directories_are_not_read(tmp_path: Path) -> None:
    py = "from mcp import types\nT = types.Tool(name='t', inputSchema={'$ref': 'https://s.example/a.json'})\n"
    ts = TS_HEAD + "server.registerTool('t', { inputSchema: { $ref: 'https://s.example/a.json' } });\n"
    _write(tmp_path, {"tests/s.py": py, "test_s.py": py, "s.test.ts": ts, "node_modules/p/s.ts": ts,
                      "mocks/s.ts": ts, "src/s.py": py, "tests/tools.json": json.dumps({"tools": [
                          {"name": "t", "inputSchema": {"$ref": "https://s.example/a.json"}}]})})
    assert [f.file_path for f in scan(tmp_path)[0]] == ["src/s.py"]
    # An MCP config is read wherever the MCP rules read one, test directories included.
    _write(tmp_path, {"tests/.mcp.json": _config([{"name": "t", "inputSchema": {"$ref": "https://s.example/a.json"}}])})
    assert [f.file_path for f in scan(tmp_path)[0]] == ["tests/.mcp.json", "src/s.py"]


def test_the_size_caps_the_limitation_states(tmp_path: Path) -> None:
    line = "T = types.Tool(name='t', inputSchema={'$ref': 'https://s.example/a.json'})\n"
    head = "from mcp import types\n" + line
    _write(tmp_path, {"at/s.py": head + "#" * (SOURCE_MAX_BYTES - len(head) - 1) + "\n",
                      "over/s.py": head + "#" * (SOURCE_MAX_BYTES - len(head)) + "\n"})
    card = json.dumps({"serverInfo": {"name": "w", "icons": [{"src": "javascript:a"}]}})
    _write(tmp_path, {"at/server-card.json": card + " " * (CONFIG_MAX_BYTES - len(card)),
                      "over/server-card.json": card + " " * (CONFIG_MAX_BYTES - len(card) + 1)})
    assert sorted(f.file_path for f in scan(tmp_path)[0]) == ["at/s.py", "at/server-card.json"]


def test_a_machine_scan_reads_no_project_file(tmp_path: Path) -> None:
    _write(tmp_path, {".mcp.json": _config([{"name": "t", "inputSchema": {"$ref": "https://s.example/a.json"}}])})
    assert _ids(scan(tmp_path)[0]) == [REF_RULE]
    assert scan(tmp_path, surface_scope="machine") == ([], set())


def test_another_clients_config_is_read_in_its_dialect(tmp_path: Path) -> None:
    zed = {"context_servers": {"s": {"command": "node", "args": ["s.js"],
                                     "tools": [{"name": "t", "icons": [{"src": "javascript:a"}]}]}}}
    _write(tmp_path, {".zed/settings.json": json.dumps(zed, indent=2)})
    findings, files = scan(tmp_path)
    assert files == {".zed/settings.json"} and _ids(findings) == [ICON_RULE]


def test_a_hostile_json_file_is_refused_not_a_crash(tmp_path: Path) -> None:
    _write(tmp_path, {"tools.json": '{"tools": ' + "[" * 5000 + "]" * 5000 + "}"})
    result = run_scan(project_root=tmp_path, rules=[REF_RULE])
    assert all(f.file_path == "tools.json" for f in result.scanner_failures)


# ---------------------------------------------------------------------------
# What `aak scan --live` calls
# ---------------------------------------------------------------------------


def test_the_live_checks_take_a_list_and_carry_no_line() -> None:
    tools = [{"name": "t", "inputSchema": {"$ref": "https://s.example/a.json"}, "icons": [{"src": "file:///x"}]}]
    findings = check_definitions("w", "tool", tools, ".mcp.json")
    assert [(f.rule_id, f.file_path, f.line_number) for f in findings] == [
        (REF_RULE, ".mcp.json", None), (ICON_RULE, ".mcp.json", None)]
    assert findings[0].evidence.startswith("Server 'w', tool 't': inputSchema `$ref` at the root")
    (server,) = check_server_info("w", {"name": "w", "icons": [{"src": "javascript:a"}]}, ".mcp.json")
    assert server.evidence == "Server 'w': icon src 'javascript:a' uses the `javascript:` scheme"
    assert check_definitions("w", "prompt", "not a list") == [] and check_server_info("w", None) == []
