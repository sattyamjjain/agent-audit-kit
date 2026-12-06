"""A decision, and what the gate decides when it cannot check an edit.

Owner decision 3: the gate fails closed. An exception anywhere in judging an edit
to a gated file (a payload it cannot read, a patch it cannot apply, a scanner that
did not finish the file, a config it cannot parse) denies the edit with a reason
that says so, unless `--on-failure allow` or `AAK_GUARD_SKIP_ON_ERROR=1` is set,
when the edit goes through with a note. The traceback goes to stderr, never into
the reason the agent reads.
"""

from __future__ import annotations

import sys
import traceback
from dataclasses import dataclass

__all__ = ["Decision", "GateError", "NONE", "failure"]


class GateError(Exception):
    """The gate cannot judge an edit; the message says why, in words an agent can act on."""


@dataclass(frozen=True)
class Decision:
    """What the gate answers.

    Attributes:
        action: `deny`, or `none` (no decision: the host's own flow goes on). There
            is no `allow`.
        reason: Why it denies, for the agent and the user.
        context: A note for the agent when it does not deny, or "".
    """

    action: str = "none"
    reason: str = ""
    context: str = ""

    @property
    def denies(self) -> bool:
        return self.action == "deny"


NONE = Decision()


def _detail(exc: BaseException) -> str:
    """The exception's type, and its message when it is one the gate wrote."""
    from agent_audit_kit.gate.codex_patch import PatchError
    from agent_audit_kit.gate.payloads import PayloadError

    if isinstance(exc, (GateError, PayloadError, PatchError)):
        return f"{type(exc).__name__}: {exc}"
    return type(exc).__name__


def failure(exc: BaseException, shown: str | None, on_failure: str) -> Decision:
    """The decision for an edit the gate could not check.

    Args:
        exc: What went wrong.
        shown: The file, as the reason names it; None when the hook input could not
            be read far enough to know it.
        on_failure: `block` (deny) or `allow` (no decision, with a note).
    """
    traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)
    what = f"this edit to {shown}" if shown else "this tool call"
    detail = _detail(exc)
    if on_failure == "block":
        return Decision(
            "deny",
            f"agent-audit-kit could not check {what} ({detail}). Ask the user to review it.",
        )
    return Decision(context=f"agent-audit-kit could not check {what} ({detail}); it was let through unchecked.")
