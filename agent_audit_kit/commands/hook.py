"""`aak hook HOST EVENT`: the command an assistant's hook runs before a tool call.

The host writes its hook JSON to stdin. The command reads it (capped at
`payloads.PAYLOAD_MAX_BYTES`), decides (`gate.decide`), and writes the host's own
output (`gate.render`). It never answers "allow", and it fails closed on its own
errors (owner decision 3) unless `--on-failure allow` or `AAK_GUARD_SKIP_ON_ERROR=1`.

Imports at load time are click and the gate's stdlib-only modules; the engine and
the scanners load only for an edit to a file the gate judges, so a tool call on a
source file costs a classification and nothing else.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import BinaryIO

import click

from agent_audit_kit.gate.hosts import EVENTS, HOSTS, events_for
from agent_audit_kit.gate.settings import FAIL_ON_LEVELS, ON_FAILURE, SHELL_MODES, GateSettings, from_options

__all__ = ["hook_cmd", "run_hook"]


def run_hook(
    host: str,
    event: str,
    stream: BinaryIO,
    settings: GateSettings,
    *,
    cwd: Path | None = None,
) -> tuple[str, str, int]:
    """Read one hook call from `stream` and return `(stdout, stderr, exit code)`.

    Every exception becomes a decision (`errors.failure`); nothing escapes.
    """
    from agent_audit_kit.gate import payloads, render
    from agent_audit_kit.gate.errors import failure

    try:
        raw = stream.read(payloads.PAYLOAD_MAX_BYTES + 1)
        request = payloads.parse(host, event, payloads.parse_bytes(raw), cwd)
    except Exception as exc:  # noqa: BLE001 - hook input it cannot read fails closed (decision 3)
        if event == "session-start":
            return render.render_session(host, f"agent-audit-kit: the session hook input could not be read "
                                               f"({type(exc).__name__}).")
        return render.render(host, event, failure(exc, None, settings.on_failure))
    if event == "session-start":
        return _session(host, request.cwd, settings)
    try:
        from agent_audit_kit.gate import decide

        decision = (decide.config_change if event == "config-change" else decide.decide)(request, settings)
    except Exception as exc:  # noqa: BLE001 - every failure is a decision, never a crash (decision 3)
        decision = failure(exc, None, settings.on_failure)
    return render.render(host, event, decision)


def _session(host: str, cwd: Path, settings: GateSettings) -> tuple[str, str, int]:
    from agent_audit_kit import __version__
    from agent_audit_kit.gate import render, session

    try:
        text = session.summary(cwd, settings, version=__version__)
    except Exception as exc:  # noqa: BLE001 - a session summary never fails the session
        text = f"agent-audit-kit {__version__}: the session check failed ({type(exc).__name__}); run `aak scan .`."
    return render.render_session(host, text)


@click.command("hook")
@click.argument("host", type=click.Choice(HOSTS))
@click.argument("event", type=click.Choice(EVENTS))
@click.option(
    "--fail-on", type=click.Choice(FAIL_ON_LEVELS), default=None,
    help="Deny an edit that adds a finding at or above this severity (default: high).",
)
@click.option(
    "--on-failure", type=click.Choice(ON_FAILURE), default=None,
    help="What an edit the gate cannot check gets: block denies it (default), allow lets it through with a note.",
)
@click.option(
    "--shell", "shell_mode", type=click.Choice(SHELL_MODES), default=None,
    help="Launch and install commands the offline feeds flag: block denies them (default), warn notes them, "
         "off does not look.",
)
def hook_cmd(host: str, event: str, fail_on: str | None, on_failure: str | None, shell_mode: str | None) -> None:
    """Judge an agent's edit or command before the host runs it (an assistant's hook runs this)."""
    if event not in events_for(host):
        click.echo(f"aak hook: {host} sends no {event} event (it sends {', '.join(events_for(host))}).", err=True)
        sys.exit(2)
    settings = from_options(fail_on, on_failure, shell_mode)
    stdout, stderr, code = run_hook(host, event, sys.stdin.buffer, settings)
    if stdout:
        click.echo(stdout)
    if stderr:
        click.echo(stderr, err=True, nl=False)
    if code:
        sys.exit(code)
