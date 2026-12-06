"""The hosts and events `aak hook` takes.

Stdlib only: `aak hook` imports this before it knows whether the edit is one to judge.
"""

from __future__ import annotations

__all__ = ["EVENTS", "HOSTS", "HOST_EVENTS", "SESSION_EVENT", "UNVERIFIED", "events_for"]

#: Every host, as `aak hook HOST` names it.
HOSTS: tuple[str, ...] = ("claude", "codex", "copilot", "cursor", "gemini", "kiro", "antigravity")

#: Every event, as `aak hook HOST EVENT` names it.
EVENTS: tuple[str, ...] = ("pre-tool-use", "config-change", "session-start", "before-shell", "before-tool")

SESSION_EVENT = "session-start"

#: The events each host sends. Claude Code alone has `ConfigChange`; Cursor sends a
#: shell command to its own `beforeShellExecution` event; Gemini CLI calls its
#: pre-tool event `BeforeTool`.
HOST_EVENTS: dict[str, tuple[str, ...]] = {
    "claude": ("pre-tool-use", "config-change", "session-start"),
    "codex": ("pre-tool-use", "session-start"),
    "copilot": ("pre-tool-use", "session-start"),
    "cursor": ("pre-tool-use", "before-shell", "session-start"),
    "gemini": ("before-tool", "session-start"),
    "kiro": ("pre-tool-use",),
    "antigravity": ("pre-tool-use",),
}

#: Hosts with no payload captured from a real client (`tests/fixtures/gate_payloads/
#: provenance.json` names each fixture's source). Their parsers read the payload
#: shape the vendor's page describes, field names read defensively, and `aak
#: integrate` writes their hooks only with `--experimental-hooks`. A host leaves
#: this set when a fixture captured with `scripts/capture_hook_payload.py` lands;
#: `tests/test_gate.py` fails on a host outside it with no captured fixture.
UNVERIFIED: frozenset[str] = frozenset({"codex", "copilot", "cursor", "gemini", "kiro", "antigravity"})


def events_for(host: str) -> tuple[str, ...]:
    """The events `host` sends, or () for an unknown host."""
    return HOST_EVENTS.get(host, ())
