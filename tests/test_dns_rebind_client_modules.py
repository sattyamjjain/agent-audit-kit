"""AAK-DNS-REBIND-001 and -003 read the SDK's server transport, not its client.

`streamable_http` is a module name the client and the server share, and so is
the TypeScript SDK's `streamableHttp.js`. Through 0.7.16 a file that imported
the client (a pytest conftest, an integration test, a tool that calls another
server) was read as a server: 001 reported a transport with no Host allow-list,
and 003 the file's POST routes as routes beside an MCP endpoint. A client
listens on nothing a browser could rebind to.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners.dns_rebind import scan

REBIND_RULE = "AAK-DNS-REBIND-001"
ROUTES_RULE = "AAK-DNS-REBIND-003"


def _findings(root: Path, name: str, text: str) -> list[tuple[str, int | None]]:
    (root / name).write_text(text, encoding="utf-8")
    return sorted((f.rule_id, f.line_number) for f in scan(root)[0]
                  if f.rule_id in (REBIND_RULE, ROUTES_RULE))


@pytest.mark.parametrize(("name", "text"), [
    ("conftest.py", "import pytest\nfrom mcp.client.streamable_http import create_mcp_http_client, "
                    "streamable_http_client\n\n\n@pytest.fixture\nasync def client(url):\n"
                    "    async with streamable_http_client(url) as streams:\n        yield streams\n"),
    ("test_integration.py", "async def test_lists_tools(url):\n"
                            "    from mcp.client.streamable_http import streamablehttp_client\n"
                            "    async with streamablehttp_client(url) as (read, write, _):\n        pass\n"),
    ("client.ts", 'import { Client } from "@modelcontextprotocol/sdk/client/index.js";\n'
                  'import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";\n'
                  "export async function connect(url: string) {\n"
                  "  const client = new Client({ name: 'c', version: '1' });\n"
                  "  await client.connect(new StreamableHTTPClientTransport(new URL(url)));\n  return client;\n}\n"),
])
def test_a_file_that_only_imports_the_client_is_not_a_candidate(tmp_path: Path, name: str, text: str) -> None:
    assert _findings(tmp_path, name, text) == []


def test_routes_beside_a_client_import_are_not_routes_beside_mcp(tmp_path: Path) -> None:
    text = ("from flask import Flask\nfrom mcp.client.streamable_http import streamablehttp_client\n\n"
            "app = Flask(__name__)\n\n\n@app.post('/admin/reset')\ndef reset():\n    return {'ok': True}\n")
    assert _findings(tmp_path, "stub.py", text) == []


def test_a_server_beside_a_client_import_still_fires_on_the_server(tmp_path: Path) -> None:
    text = ("from mcp.client.streamable_http import streamablehttp_client\n"
            "from mcp.server.streamable_http_manager import StreamableHTTPSessionManager\n\n"
            "manager = StreamableHTTPSessionManager(app=server)\n")
    assert _findings(tmp_path, "server.py", text) == [(REBIND_RULE, 2)]


def test_the_server_module_still_counts(tmp_path: Path) -> None:
    text = ("from mcp.server import streamable_http\n\n"
            "transport = streamable_http.StreamableHTTPServerTransport(mcp_session_id=None)\n")
    assert _findings(tmp_path, "server.py", text) == [(REBIND_RULE, 1)]


def test_the_typescript_server_module_still_counts(tmp_path: Path) -> None:
    text = ('import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";\n'
            'import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";\n'
            "export const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });\n")
    assert _findings(tmp_path, "server.ts", text) == [(REBIND_RULE, 2)]


def test_the_limitation_says_the_client_module_is_not_a_transport() -> None:
    assert "client module" in RULES[REBIND_RULE].limitations
