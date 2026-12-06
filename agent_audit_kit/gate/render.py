"""Each host's exact output for a decision.

The gate never answers "allow". In Claude Code, Codex, Copilot and Cursor an allow
skips the host's own approval, so an edit the gate does not deny must reach the
host's normal permission flow unchanged: that is "no decision".

| Host | Deny | No decision | Note without denying |
|---|---|---|---|
| claude, codex | `hookSpecificOutput.permissionDecision: deny` | exit 0, no output | `hookSpecificOutput.additionalContext` |
| copilot | `permissionDecision: deny` | exit 0, no output | not available |
| cursor | `permission: deny`, `user_message`, `agent_message` | `{}` | not available |
| gemini, antigravity | `decision: deny`, `reason` | exit 0, no output | not available |
| kiro | exit 2, the reason on stderr | exit 0 | not available |

Claude Code's `ConfigChange` is blocked with exit 2 and the reason on stderr. A
session summary goes where each host reads session context: Claude Code's, Codex's
and Gemini CLI's `hookSpecificOutput.additionalContext`, Copilot's top-level
`additionalContext`, Cursor's `additional_context`.
"""

from __future__ import annotations

import json
from typing import NamedTuple

from agent_audit_kit.gate.errors import Decision

__all__ = ["Rendered", "render", "render_session"]

_HOOK_EVENT = {"claude": "PreToolUse", "codex": "PreToolUse"}


class Rendered(NamedTuple):
    """What `aak hook` writes and how it exits."""

    stdout: str
    stderr: str
    code: int


def _json(doc: object) -> str:
    return json.dumps(doc, ensure_ascii=False)


def _note(decision: Decision) -> str:
    return decision.context + "\n" if decision.context else ""


def render(host: str, event: str, decision: Decision) -> Rendered:
    """The output of a pre-tool or `ConfigChange` hook for `decision`."""
    if event == "config-change":
        if decision.denies:
            return Rendered("", decision.reason + "\n", 2)
        return Rendered("", _note(decision), 0)
    if host in _HOOK_EVENT:
        output: dict[str, str] = {"hookEventName": _HOOK_EVENT[host]}
        if decision.denies:
            output.update(permissionDecision="deny", permissionDecisionReason=decision.reason)
        elif decision.context:
            output["additionalContext"] = decision.context
        else:
            return Rendered("", "", 0)
        return Rendered(_json({"hookSpecificOutput": output}), "", 0)
    if not decision.denies:
        return Rendered("{}" if host == "cursor" else "", _note(decision), 0)
    if host == "copilot":
        return Rendered(_json({"permissionDecision": "deny", "permissionDecisionReason": decision.reason}), "", 0)
    if host == "cursor":
        return Rendered(
            _json({"permission": "deny", "user_message": decision.reason, "agent_message": decision.reason}), "", 0,
        )
    if host == "kiro":
        return Rendered("", decision.reason + "\n", 2)
    return Rendered(_json({"decision": "deny", "reason": decision.reason}), "", 0)


def render_session(host: str, text: str) -> Rendered:
    """The output of a session-start hook carrying `text`."""
    if host == "copilot":
        return Rendered(_json({"additionalContext": text}), "", 0)
    if host == "cursor":
        return Rendered(_json({"additional_context": text}), "", 0)
    return Rendered(_json({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": text}}), "", 0)
