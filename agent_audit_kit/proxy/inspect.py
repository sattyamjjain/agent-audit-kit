"""What the proxy checks in the messages it forwards. Every result is a log
event; nothing here can hold, change or drop a message.

A `tools/list` result goes through `tool_poisoning.check_server_tools`, the
code `aak scan` runs on a config's inline `tools`, so a tool the server
returns at run time is judged exactly as the same tool written into a config
would be (AAK-POISON-001 to -006 and -008). The routing-header check is
`mcp_wire.streamable_http.routing_header_problems`.
"""

from __future__ import annotations

from typing import Any

from agent_audit_kit.proxy.events import clip
from agent_audit_kit.scanners.tool_poisoning import check_server_tools


def tools_list_events(server_name: str, result: Any) -> list[dict[str, Any]]:
    """One event per POISON finding on a `tools/list` result's tools.

    Each tool is checked on its own so its event can name it; a finding the
    server name itself raises would repeat per tool, so repeats are dropped.
    """
    tools = result.get("tools") if isinstance(result, dict) else None
    if not isinstance(tools, list):
        return []
    events: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = tool.get("name")
        for finding in check_server_tools(server_name, [tool]):
            key = (finding.rule_id, finding.evidence)
            if key in seen:
                continue
            seen.add(key)
            events.append({
                "rule": finding.rule_id,
                "severity": finding.severity.value,
                "title": finding.title,
                "tool": clip(name) if isinstance(name, str) else None,
                "evidence": finding.evidence,
            })
    return events
