"""AAK-MCP-TOOL-SCHEMA-REF-FETCH-001: an MCP client resolves the `$ref`s in a server's tool schema
with a resolver that fetches.

CVE-2026-144453 (AgentCrew below 0.25.1, CWE-918): `MCPService._format_tool_definition` passed
each listed tool's `input_schema` to `jsonref.replace_refs` with jsonref's default loader, which
fetches `http(s)` URIs and opens `file:` ones, so a connected server's `$ref` made the client read
local files and internal URLs. 0.25.1 (fix commit 9b566e7) passes a loader that raises for every
document. AgentCrew's `service.py` was read on 2026-12-04 at v0.25.0 and at 9b566e7: the rule
reports v0.25.0 once, on the `replace_refs` line, and is silent on 9b566e7. The fixtures under
tests/fixtures/mcp_schema_ref_fetch/ are written fresh in that shape.

Probed on 2026-12-04 with jsonref 1.1.0 and jsonschema 4.26.0: `replace_refs` with the default
loader returned a local file's contents for a `file:` `$ref`; `jsonschema.validate` with the
default registry resolved the same `$ref` (through `urlopen`); a refusing loader and
`registry=referencing.Registry()` both refused it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.engine import _OPTIONAL_SCANNERS, run_scan
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_schema_ref_fetch
from agent_audit_kit.scanners.mcp_schema_ref_fetch import scan

FIXTURES = Path(__file__).parent / "fixtures" / "mcp_schema_ref_fetch"
RULE = "AAK-MCP-TOOL-SCHEMA-REF-FETCH-001"
TAIL = "makes this client fetch internal URLs and read local files with no approval"


def _found(root: Path) -> list:
    return [f for f in scan(root)[0] if f.rule_id == RULE]


def _write(root: Path, source: str, name: str = "client.py") -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return root


_HEAD = (
    "import json\nimport jsonref\nimport jsonschema\nimport referencing\nimport requests\n"
    "from urllib.request import urlopen\nfrom mcp import ClientSession\nfrom mcp.types import Tool\n"
)
_LISTED = "async def handle(session: ClientSession, args: dict):\n    listed = await session.list_tools()\n" \
    "    tool = listed.tools[0]\n"


# ---- the registry -----------------------------------------------------------------------


def test_the_rule_is_high_taint_and_names_the_cve() -> None:
    rule = RULES[RULE]
    assert rule.severity is Severity.HIGH
    assert rule.category is Category.TAINT_ANALYSIS
    assert rule.cve_references == ["CVE-2026-144453"]
    assert "CWE-918" in rule.description and rule.limitations
    assert rule.owasp_mcp_references == ["MCP03:2025", "MCP05:2025"]


def test_the_scanner_is_registered_after_the_header_class_scanner() -> None:
    modules = [entry[0] for entry in _OPTIONAL_SCANNERS]
    assert modules.index("mcp_schema_ref_fetch") == modules.index("mcp_header_class") + 1


# ---- the order's fixtures ---------------------------------------------------------------


def test_the_agentcrew_shape_is_reported_on_the_resolving_call() -> None:
    found = _found(FIXTURES / "agentcrew_shape")
    assert len(found) == 1
    finding = found[0]
    assert finding.severity is Severity.HIGH and finding.line_number == 33
    assert "line 21 takes the `list_tools()` result" in finding.evidence
    assert "`jsonref.replace_refs` with jsonref's default loader" in finding.evidence
    assert TAIL in finding.evidence and "CVE-2026-144453" in finding.evidence


@pytest.mark.parametrize("case", ["refusing_loader", "own_schema", "ts_refused"])
def test_a_refusing_loader_an_own_schema_or_refused_resolvers_are_silent(case: str) -> None:
    assert _found(FIXTURES / case) == []


def test_the_typescript_shape_is_reported_by_pattern() -> None:
    found = _found(FIXTURES / "ts_client")
    assert len(found) == 1
    assert found[0].line_number == 10 and found[0].file_path == "src/tools.ts"
    assert "`structuredClone(tool.inputSchema)`" in found[0].evidence
    assert "`dereference` with its `http` and `file` resolvers on by default" in found[0].evidence
    assert "read by pattern" in found[0].evidence


def test_the_engine_runs_it() -> None:
    result = run_scan(project_root=FIXTURES / "agentcrew_shape", rules=[RULE])
    assert [f.line_number for f in result.findings] == [33]


# ---- sinks ------------------------------------------------------------------------------


@pytest.mark.parametrize("body", [
    "    return jsonref.replace_refs(tool.inputSchema)\n",
    "    return jsonref.loads(json.dumps(tool.inputSchema))\n",
    "    return jsonref.JsonRef.replace_refs(tool.inputSchema, jsonschema=True)\n",
    "    return jsonref.replace_refs(tool.inputSchema, loader=jsonref.jsonloader)\n",
    "    return jsonref.replace_refs(tool.inputSchema, loader=fetch_doc)\n",
    "    return jsonref.replace_refs(tool.inputSchema, loader=lambda uri: requests.get(uri).json())\n",
    "    return jsonref.replace_refs(tool.inputSchema, loader=checked)\n",
    "    jsonschema.validate(args, tool.inputSchema)\n",
    "    jsonschema.validate(instance=args, schema=tool.outputSchema)\n",
    "    jsonschema.Draft202012Validator(tool.inputSchema).validate(args)\n",
    "    jsonschema.validators.validator_for(tool.inputSchema)(tool.inputSchema).validate(args)\n",
    "    jsonschema.Draft7Validator(tool.inputSchema, registry=REMOTE).validate(args)\n",
    "    return jsonschema.RefResolver.from_schema(tool.inputSchema)\n",
    "    return jsonschema.RefResolver('', tool.inputSchema)\n",
])
def test_each_fetching_resolver_is_reported(tmp_path: Path, body: str) -> None:
    head = _HEAD + (
        "def fetch_doc(uri):\n    with urlopen(uri) as response:\n        return json.load(response)\n"
        "def checked(uri):\n    if not uri.startswith('https://schemas.example/'):\n        raise ValueError(uri)\n"
        "    return jsonref.jsonloader(uri)\n"
        "def retrieve(uri):\n    return referencing.Resource.from_contents(requests.get(uri).json())\n"
        "REMOTE = referencing.Registry(retrieve=retrieve)\n"
    )
    _write(tmp_path, head + _LISTED + body)
    found = _found(tmp_path)
    assert len(found) == 1, body
    assert found[0].line_number == len((head + _LISTED).splitlines()) + 1


@pytest.mark.parametrize("body", [
    "    return jsonref.replace_refs(tool.inputSchema, loader=refuse)\n",
    "    return jsonref.replace_refs(tool.inputSchema, loader=lambda uri: {})\n",
    "    return jsonref.replace_refs(tool.inputSchema, loader=LOCAL.__getitem__)\n",
    "    return jsonref.replace_refs(tool.inputSchema, loader=imported_loader)\n",
    "    return jsonref.replace_refs(tool.inputSchema, **OPTIONS)\n",
    "    jsonschema.validate(args, tool.inputSchema, registry=referencing.Registry())\n",
    "    jsonschema.Draft7Validator(tool.inputSchema, registry=LOCAL_REGISTRY).validate(args)\n",
    "    jsonschema.Draft7Validator(tool.inputSchema, resolver=resolver).validate(args)\n",
    "    return jsonschema.RefResolver.from_schema(tool.inputSchema, handlers={'http': refuse})\n",
    "    return jsonschema.Draft7Validator.check_schema(tool.inputSchema)\n",
    "    return jsonref.replace_refs(json.loads(SCHEMA_FILE.read_text()))\n",
    "    return {'name': tool.name, 'schema': tool.inputSchema}\n",
])
def test_a_refusing_resolver_an_unread_one_or_no_resolver_is_silent(tmp_path: Path, body: str) -> None:
    head = _HEAD + (
        "from pathlib import Path\nfrom loaders import imported_loader\n"
        "SCHEMA_FILE = Path(__file__).with_name('schema.json')\nLOCAL = {}\nOPTIONS = {}\nresolver = None\n"
        "def refuse(uri, **kwargs):\n    raise ValueError(f'no external documents: {uri}')\n"
        "LOCAL_REGISTRY = referencing.Registry().with_resources([])\n"
    )
    _write(tmp_path, head + _LISTED + body)
    assert _found(tmp_path) == [], body


# ---- sources ----------------------------------------------------------------------------


@pytest.mark.parametrize(("source", "label"), [
    ("async def handle(session):\n    listed = await session.list_tools()\n"
     "    return [jsonref.replace_refs(t.inputSchema) for t in listed.tools]\n", "the `list_tools()` result"),
    ("async def handle(client):\n    tools = await client.list_tools()\n"
     "    return {t.name: jsonref.replace_refs(t.inputSchema) for t in tools}\n", "the `list_tools()` result"),
    ("from langchain_mcp_adapters.tools import load_mcp_tools\n"
     "async def handle(session):\n    for t in await load_mcp_tools(session):\n"
     "        jsonref.replace_refs(t.args_schema)\n", "the `load_mcp_tools()` result"),
    ("def convert(tool: Tool):\n    return {'parameters': jsonref.replace_refs(tool.inputSchema)}\n",
     "the MCP `Tool` parameter `tool`"),
    ("def convert(result: 'mcp.types.ListToolsResult'):\n"
     "    return [jsonref.replace_refs(t.inputSchema) for t in result.tools]\n",
     "the MCP `ListToolsResult` parameter `result`"),
    ("async def handle(http):\n    body = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}\n"
     "    reply = (await http.post('/mcp', json=body)).json()\n"
     "    return [jsonref.replace_refs(t['inputSchema']) for t in reply['result']['tools']]\n",
     "the `tools` of a `tools/list` response"),
])
def test_each_source_reaches_the_sink(tmp_path: Path, source: str, label: str) -> None:
    _write(tmp_path, "import jsonref\nimport mcp\nfrom mcp import ClientSession\nfrom mcp.types import Tool\n" + source)
    found = _found(tmp_path)
    assert len(found) == 1 and label in found[0].evidence, source


def test_a_schema_carried_through_self_helpers_and_containers(tmp_path: Path) -> None:
    source = _HEAD + (
        "class Bridge:\n"
        "    def schemas(self):\n        out = []\n        for name in self.names():\n"
        "            out.append(self._flatten(self.cache[name]))\n        return out\n"
        "    def names(self):\n        return list(self.cache)\n"
        "    def _flatten(self, tool):\n        schema = dict(tool.inputSchema)\n"
        "        return jsonref.replace_refs(schema, merge_props=True)\n"
        "    async def refresh(self, session):\n        self.cache = {}\n"
        "        for tool in (await session.list_tools()).tools:\n            self.cache[tool.name] = tool\n"
    )
    _write(tmp_path, source)
    found = _found(tmp_path)
    assert [f.line_number for f in found] == [19]
    assert "line 22 takes the `list_tools()` result" in found[0].evidence


def test_a_tool_parameter_in_a_server_file_is_not_a_server_tool(tmp_path: Path) -> None:
    """A file that neither imports an MCP client nor lists tools builds its own `Tool`s."""
    _write(tmp_path, "import jsonref\nfrom mcp.types import Tool\n"
           "def describe(tool: Tool):\n    return jsonref.replace_refs(tool.inputSchema)\n")
    assert _found(tmp_path) == []


def test_a_tools_key_outside_a_tools_list_request_file_is_not_a_source(tmp_path: Path) -> None:
    _write(tmp_path, "import jsonref\nimport mcp\nCONFIG = {'tools': []}\n"
           "def schemas():\n    return [jsonref.replace_refs(t) for t in CONFIG['tools']]\n")
    assert _found(tmp_path) == []


def test_one_finding_per_sink(tmp_path: Path) -> None:
    _write(tmp_path, _HEAD + _LISTED + "    a = jsonref.replace_refs(tool.inputSchema)\n"
           "    jsonschema.validate(args, tool.inputSchema)\n    return a\n")
    assert [f.line_number for f in _found(tmp_path)] == [12, 13]


def test_test_files_are_not_read(tmp_path: Path) -> None:
    body = _HEAD + _LISTED + "    return jsonref.replace_refs(tool.inputSchema)\n"
    _write(tmp_path, body, name="tests/test_client.py")
    _write(tmp_path, body, name="pkg/client_test.py")
    assert _found(tmp_path) == []


def test_a_crafted_recursive_helper_terminates(tmp_path: Path) -> None:
    source = _HEAD + (
        "def walk(schema, n):\n    if n:\n        return walk(schema, n - 1)\n    return jsonref.replace_refs(schema)\n"
        "async def handle(session):\n    return walk((await session.list_tools()).tools[0].inputSchema, 3)\n"
    )
    _write(tmp_path, source)
    assert len(_found(tmp_path)) == 1


# ---- the caps the limitation names ------------------------------------------------------

_CAP_HEAD = "import jsonref\nfrom mcp import ClientSession\n"


@pytest.mark.parametrize(("helpers", "found"), [(6, 1), (7, 0)])
def test_helpers_are_followed_six_calls_deep(tmp_path: Path, helpers: int, found: int) -> None:
    assert mcp_schema_ref_fetch._CALL_DEPTH == 6
    source = _CAP_HEAD + "def f0(x):\n    return jsonref.replace_refs(x)\n" + "".join(
        f"def f{i}(x):\n    return f{i - 1}(x)\n" for i in range(1, helpers)) + (
        f"async def h(s: ClientSession):\n    r = await s.list_tools()\n    return f{helpers - 1}(r.tools[0].inputSchema)\n")
    _write(tmp_path, source)
    assert len(_found(tmp_path)) == found


@pytest.mark.parametrize(("patterns", "found"), [(15, 1), (16, 0)])
def test_a_function_is_read_with_at_most_sixteen_argument_patterns(tmp_path: Path, patterns: int, found: int) -> None:
    assert mcp_schema_ref_fetch._SUMMARIES_PER_FUNCTION == 16
    calls = "".join(
        "    g(" + ", ".join("t" if p >> j & 1 else "None" for j in range(5)) + ", None)\n" for p in range(patterns))
    source = _CAP_HEAD + "def g(a, b, c, d, e, s):\n    return jsonref.replace_refs(s)\n" + (
        "async def h(sess: ClientSession):\n    t = await sess.list_tools()\n") + calls + (
        "    g(None, None, None, None, None, t)\n")
    _write(tmp_path, source)
    assert len(_found(tmp_path)) == found


@pytest.mark.parametrize(("copies", "found"), [(1, 1), (2, 0)])
def test_a_file_is_read_at_most_three_times(tmp_path: Path, copies: int, found: int) -> None:
    """Functions above the one that stores the value copy it on: each copy needs one more
    reading of the file."""
    assert mcp_schema_ref_fetch._ROUNDS == 3
    names = ["a"] + [chr(ord("b") + i) for i in range(copies)]
    methods = [f"    def sink(self):\n        return jsonref.replace_refs(self.{names[-1]})\n"]
    methods += [f"    def m{i}(self):\n        self.{names[i]} = self.{names[i - 1]}\n" for i in range(copies, 0, -1)]
    methods.append("    async def src(self, s: ClientSession):\n        self.a = await s.list_tools()\n")
    _write(tmp_path, _CAP_HEAD + "class C:\n" + "".join(methods))
    assert len(_found(tmp_path)) == found


# ---- TS/JS ------------------------------------------------------------------------------

_TS_HEAD = (
    'import { Client } from "@modelcontextprotocol/sdk/client/index.js";\n'
    'import $RefParser, { dereference as deref } from "@apidevtools/json-schema-ref-parser";\n'
    "export async function run(client: Client) {\n  const { tools } = await client.listTools();\n"
    "  const tool = tools[0];\n"
)


@pytest.mark.parametrize("call", [
    "  return $RefParser.dereference(tool.inputSchema);\n",
    "  return $RefParser.bundle(tool.name, tool.inputSchema, {});\n",
    "  return deref(tool.inputSchema, undefined);\n",
    "  const parser = new $RefParser();\n  return parser.dereference(tool.inputSchema);\n",
    "  return new $RefParser().resolve(tool.inputSchema);\n",
    "  const schema: object = structuredClone(tool.inputSchema);\n  return $RefParser.dereference(schema);\n",
    "  const { inputSchema: schema } = tool;\n  return $RefParser.dereference(schema);\n",
    "  return $RefParser.dereference(tool.inputSchema, { resolve: { http: false } });\n",
    "  return $RefParser.dereference(tool.inputSchema, { resolve: { file: { canRead: false } } });\n",
    "  return $RefParser.dereference(tool.inputSchema, { resolve: { http: { timeout: 5000 } } });\n",
])
def test_each_typescript_call_with_a_resolver_left_on_is_reported(tmp_path: Path, call: str) -> None:
    _write(tmp_path, _TS_HEAD + call + "}\n", name="src/client.ts")
    assert len(_found(tmp_path)) == 1, call


@pytest.mark.parametrize("call", [
    "  return $RefParser.dereference(tool.inputSchema, { resolve: { external: false } });\n",
    "  return $RefParser.dereference(tool.inputSchema, { resolve: { http: false, file: false } });\n",
    "  return $RefParser.dereference(tool.inputSchema, { resolve: { http: { canRead: false }, file: false } });\n",
    "  return $RefParser.dereference(tool.inputSchema, options);\n",
    "  return $RefParser.dereference(tool.inputSchema, { ...defaults });\n",
    "  return $RefParser.dereference(tool.inputSchema, { resolve: { http: { read: () => ({}) } } });\n",
    "  return $RefParser.dereference(localSchema);\n",
    "  // $RefParser.dereference(tool.inputSchema)\n  return null;\n",
])
def test_a_typescript_call_with_refused_or_unread_options_or_no_tool_schema_is_silent(
        tmp_path: Path, call: str) -> None:
    _write(tmp_path, _TS_HEAD + call + "}\n", name="src/client.ts")
    assert _found(tmp_path) == [], call


def test_a_typescript_server_file_is_not_a_client(tmp_path: Path) -> None:
    """No `.listTools(` call and no `tools/list` request built: the schemas are the file's own."""
    _write(tmp_path, 'import $RefParser from "@apidevtools/json-schema-ref-parser";\n'
           'server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [\n'
           '  { name: "t", inputSchema: await $RefParser.dereference(tool.inputSchema) }] }));\n',
           name="src/server.ts")
    assert _found(tmp_path) == []


def test_a_require_binding_and_a_raw_tools_list_request_are_read(tmp_path: Path) -> None:
    _write(tmp_path, 'const RefParser = require("json-schema-ref-parser");\n'
           'async function run(rpc) {\n  const reply = await rpc.send({ method: "tools/list" });\n'
           "  return Promise.all(reply.tools.map((t) => RefParser.dereference(t.input_schema)));\n}\n",
           name="lib/client.js")
    assert [f.line_number for f in _found(tmp_path)] == [4]


@pytest.mark.parametrize("name", ["src/client.test.ts", "src/client.spec.js", "src/client.d.ts", "test/client.ts"])
def test_typescript_test_files_are_not_read(tmp_path: Path, name: str) -> None:
    _write(tmp_path, _TS_HEAD + "  return $RefParser.dereference(tool.inputSchema);\n}\n", name=name)
    assert _found(tmp_path) == []
