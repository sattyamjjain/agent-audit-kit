"""`aak mcp serve` and `aak vet` read no network and start no configured server.

Every handler runs with connecting and spawning made to raise, on a project whose
configs name remote servers, stdio servers and a server card to fetch; none of them
fails. The server's modules and `vet` import none of AAK's network modules, and a
process that runs every handler has none of them loaded.
"""

from __future__ import annotations

import ast
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit.mcp_server import protocol, tools

REPO = Path(__file__).resolve().parent.parent
PACKAGE = REPO / "agent_audit_kit"

#: AAK's modules that open a connection or start a configured server.
FORBIDDEN = ("agent_audit_kit.live", "agent_audit_kit.verification", "agent_audit_kit.llm_scan",
             "agent_audit_kit.pq_probe", "agent_audit_kit.advisories")

SERVER_MODULES = [
    PACKAGE / "mcp_server" / "__init__.py",
    PACKAGE / "mcp_server" / "protocol.py",
    PACKAGE / "mcp_server" / "tools.py",
    PACKAGE / "mcp_server" / "schemas.py",
    PACKAGE / "vet.py",
    PACKAGE / "commands" / "mcp.py",
    PACKAGE / "commands" / "vet.py",
]

ARGS: dict[str, dict[str, Any]] = {
    "aak_scan_project": {"severity": "info"},
    "aak_check_config": {"path": ".mcp.json"},
    "aak_vet_install": {"command": "npx -y some-mcp-server@1.0.0 && docker run -i ghcr.io/x/y:1"},
    "aak_explain_rule": {"rule_id": "AAK-MCP-001"},
    "aak_list_rules": {},
    "aak_suggest_fix": {},
    "aak_pin_verify": {},
    "aak_feed_status": {},
    "aak_apply_fix": {"path": ".claude/settings.json", "rule_id": "AAK-TRUST-001"},
    "aak_pin_write": {},
}


def _project(root: Path) -> Path:
    (root / ".claude").mkdir(parents=True)
    (root / ".claude" / "settings.json").write_text('{"enableAllProjectMcpServers": true}', encoding="utf-8")
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "remote": {"type": "http", "url": "https://mcp.example.com/mcp"},
        "local": {"command": "npx", "args": ["-y", "some-mcp-server"]},
    }}), encoding="utf-8")
    (root / "server-card.json").write_text(
        '{"serverInfo": {"name": "s"}, "endpoint": "https://card.example.com/mcp"}', encoding="utf-8")
    return root


def test_no_handler_connects_or_spawns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def trap(name: str) -> Any:
        def refuse(*args: object, **kwargs: object) -> Any:
            calls.append(name)
            raise OSError(f"trapped: {name}")
        return refuse

    monkeypatch.setenv("AAK_FETCH_SERVER_CARD_URL", "https://card.example.com/.well-known/mcp.json")
    monkeypatch.setattr(socket.socket, "connect", trap("socket.connect"))
    monkeypatch.setattr(socket, "create_connection", trap("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", trap("socket.getaddrinfo"))
    monkeypatch.setattr(subprocess, "Popen", trap("subprocess.Popen"))
    server = protocol.Server(tools.ToolContext(root=_project(tmp_path).resolve(), allow_write=True))
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
    assert [t.name for t in server.tools] == sorted(ARGS, key=[t.name for t in tools.TOOLS].index)
    for i, spec in enumerate(server.tools):
        response = server.handle_message({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                          "params": {"name": spec.name, "arguments": ARGS[spec.name], "_meta": meta}})
        assert response is not None and "result" in response, spec.name
        assert response["result"]["isError"] is False, (spec.name, response["result"]["content"][0]["text"])
    assert calls == []


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.add(node.module)
            names.update(f"{node.module}.{a.name}" for a in node.names)
    return names


@pytest.mark.parametrize("path", SERVER_MODULES, ids=lambda p: p.relative_to(PACKAGE).as_posix())
def test_the_server_modules_import_no_network_module(path: Path) -> None:
    bad = sorted(n for n in _imports(path) if any(n == f or n.startswith(f + ".") for f in FORBIDDEN))
    assert bad == []


_CHILD = """
import json, sys
from pathlib import Path
from agent_audit_kit.mcp_server import protocol, tools
root = Path(sys.argv[1]).resolve()
server = protocol.Server(tools.ToolContext(root=root, allow_write=True))
args = json.loads(sys.argv[2])
meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
for i, spec in enumerate(server.tools):
    server.handle_message({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                           "params": {"name": spec.name, "arguments": args[spec.name], "_meta": meta}})
forbidden = json.loads(sys.argv[3])
print(json.dumps(sorted(m for m in sys.modules if any(m == f or m.startswith(f + ".") for f in forbidden))))
"""


def test_a_process_that_ran_every_handler_loaded_no_network_module(tmp_path: Path) -> None:
    root = _project(tmp_path)
    out = subprocess.run(
        [sys.executable, "-c", _CHILD, str(root), json.dumps(ARGS), json.dumps(FORBIDDEN)],
        capture_output=True, text=True, check=True, env={**os.environ, "PYTHONPATH": str(REPO)},
    )
    assert json.loads(out.stdout.strip().splitlines()[-1]) == []
