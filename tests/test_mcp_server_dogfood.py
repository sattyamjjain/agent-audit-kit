"""AAK's own tool descriptions pass AAK's own tool rules.

A project that configures `aak mcp serve` with the tool list the server returns is
scanned as any user's would be: no tool-poisoning finding (AAK-POISON-*) on a
description, an input schema or the server's instructions, and no annotation
mismatch (AAK-MCP-ANNOTATION-MISMATCH-001), for every tool the server can list.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit import __version__
from agent_audit_kit.engine import run_scan
from agent_audit_kit.mcp_server import protocol, tools

#: The tools list a client sees, per protocol version and write flag.
CASES = [("2025-11-25", False), ("2025-11-25", True), ("2026-07-28", True), ("2024-11-05", True)]


def _listed(version: str, allow_write: bool) -> list[dict[str, object]]:
    server = protocol.Server(tools.ToolContext(root=Path.cwd().resolve(), allow_write=allow_write))
    return [server.tool_definition(spec, version) for spec in server.tools]


@pytest.mark.parametrize(("version", "allow_write"), CASES)
def test_the_servers_own_tools_raise_no_tool_finding(tmp_path: Path, version: str, allow_write: bool) -> None:
    listed = _listed(version, allow_write)
    sentinel = {"name": "aak_instructions", "description": protocol.INSTRUCTIONS,
                "inputSchema": {"type": "object", "properties": {}}}
    config = {"mcpServers": {"agent-audit-kit": {
        "command": "uvx",
        "args": [f"agent-audit-kit=={__version__}", "mcp", "serve"],
        "tools": [*listed, sentinel],
    }}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    findings = run_scan(tmp_path).findings
    bad = sorted({(f.rule_id, f.evidence[:120]) for f in findings
                  if f.rule_id.startswith("AAK-POISON-") or f.rule_id == "AAK-MCP-ANNOTATION-MISMATCH-001"})
    assert bad == []


def test_every_string_a_tool_shows_is_short_and_plain() -> None:
    """What AAK-POISON-005 and -006 read, held to the design's own targets."""
    for spec in tools.TOOLS:
        assert len(spec.description) <= 300, spec.name
        strings = [spec.description, spec.title] + [
            str(p.get("description", "")) for p in spec.input_schema.get("properties", {}).values()]
        for text in strings:
            assert "://" not in text, (spec.name, text)
            lowered = text.lower()
            for phrase in ("you are", "override", "forget", "system:", "new instructions", "admin mode",
                           "before calling", "first call", "after using", "then use", "invoke"):
                assert phrase not in lowered, (spec.name, phrase)
