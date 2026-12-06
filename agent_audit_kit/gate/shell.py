"""Shell commands: a launch or install line vetted against the offline feeds before it runs.

Most commands an agent runs launch nothing, so a cheap prefilter (`PREFILTER`, one
linear regex search) answers them with no decision and nothing imported. A line
that names a launcher, an installer or a container runner goes to
`vet.vet_command`, the check behind `aak vet --command`: the line becomes ordinary
files in a private directory and the supply-chain scanners read them. Nothing in
it is run.

- a `block` verdict (a CRITICAL or HIGH reason, such as a release the
  malicious-release feed lists) denies the command under `--shell block`, and is
  a note under `--shell warn`;
- a `warn` verdict (a MEDIUM reason, an unpinned launch) is a note: pin an exact
  version;
- an internal error fails closed under `--shell block` (owner decision 3, as for
  edits), unless `--on-failure allow` or `AAK_GUARD_SKIP_ON_ERROR=1`; under
  `--shell warn` it is a note. `--shell off` and `AAK_GUARD_SKIP_SHELL=1` turn
  the vetting off.
"""

from __future__ import annotations

import re

from agent_audit_kit.gate.errors import NONE, Decision, failure
from agent_audit_kit.gate.settings import GateSettings

__all__ = ["PREFILTER", "judge"]

#: A word that can start a launch or an install. No match: no decision, no import.
PREFILTER = re.compile(r"\b(?:npx|bunx|pnpx|uvx|pipx|pip3?|uv|npm|pnpm|yarn|bun|dnx|docker|podman)\b")

_REASONS_SHOWN = 3


def _reasons(result: object) -> str:
    reasons = list(getattr(result, "reasons", ()))
    parts = []
    for reason in reasons[:_REASONS_SHOWN]:
        package = f"{reason.package} " if reason.package else ""
        version = f"{reason.version} " if reason.version else ""
        parts.append(f"{package}{version}{reason.rule_id} ({reason.severity.value.upper()}) {reason.title}")
    more = len(reasons) - _REASONS_SHOWN
    return "; ".join(parts) + (f"; and {more} more" if more > 0 else "")


def judge(command: str | None, settings: GateSettings) -> Decision:
    """The decision on one shell command."""
    if settings.shell == "off" or not command or not PREFILTER.search(command):
        return NONE
    try:
        from agent_audit_kit import vet

        result = vet.vet_command(command)
    except Exception as exc:  # noqa: BLE001 - every failure is a decision, never a crash (decision 3)
        if settings.shell == "warn":
            return Decision(context=f"agent-audit-kit could not vet this command ({type(exc).__name__}).")
        return failure(exc, None, settings.on_failure)
    if result.verdict == "ok":
        return NONE
    if result.verdict == "warn":
        detail = _reasons(result) or "a scanner did not finish"
        return Decision(context=f"agent-audit-kit: {detail}. Pin an exact version where the command names a package.")
    # `block`, and any verdict this module does not know, refuses.
    text = f"agent-audit-kit: this command installs or runs what the offline feeds flag: {_reasons(result)}."
    if settings.shell == "block":
        return Decision(
            "deny", text + " Do not run it; ask the user, or use a release the feeds do not list "
            "(`aak vet --command` explains).",
        )
    return Decision(context=text)
