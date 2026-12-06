"""The `--live` options `aak scan`, `aak pin` and `aak verify` share (`agent_audit_kit/live/`).

`live_options` adds them to a command; `live_settings` turns what was given into
`LiveOptions`, or None without `--live`, and refuses a companion option given
without it. None of them has an `.agent-audit-kit.yml` key, and none is read
from one: the config can come with the repository being scanned, and `--live`
starts the programs that repository names (the `--probe-tls` precedent).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

import click

from agent_audit_kit.live.options import DEFAULT_TIMEOUT, LiveOptions

F = TypeVar("F", bound=Callable[..., Any])

LIVE_HELP = (
    "Start each configured stdio MCP server after you approve it, connect to each https server, and "
    "list their tools, prompts and resources, then run the tool-poisoning rules on what they return. "
    "Never calls a tool or sends a credential. Starts local processes and makes network connections; "
    "command line only, no config-file key."
)

_OPTIONS = (
    click.option("--live", "live", is_flag=True, default=False, help=LIVE_HELP),
    click.option(
        "--yes", "yes", is_flag=True, default=False,
        help="With --live: approve every stdio server without asking, for CI (in a disposable container: "
             "starting a server runs its code). Each is printed with its command line before it starts.",
    ),
    click.option(
        "--live-server", "live_server", multiple=True, metavar="NAME",
        help="With --live: contact only the configured server NAME (repeatable).",
    ),
    click.option(
        "--live-timeout", "live_timeout", type=click.IntRange(1, 120), default=DEFAULT_TIMEOUT, metavar="SECONDS",
        help=f"With --live: the time one server gets, from its start to its last list (1 to 120, "
             f"default {DEFAULT_TIMEOUT}).",
    ),
    click.option(
        "--live-env", "live_env", multiple=True, metavar="NAME",
        help="With --live: expand ${NAME} in a server's env and headers from your environment (repeatable). "
             "An entry naming any other variable is left unset, and a header without one is not sent.",
    ),
    click.option(
        "--live-allow-private", "live_allow_private", is_flag=True, default=False,
        help="With --live: also contact https servers at private addresses (RFC 1918, CGNAT, unique-local). "
             "Link-local and cloud metadata addresses are never contacted.",
    ),
    click.option(
        "--live-out", "live_out", type=click.Path(dir_okay=False), default=None, metavar="FILE",
        help="With --live: write what each server listed, and why any was not, to FILE as JSON (live-v1).",
    ),
)

#: The parameter names `live_options` adds, in order.
LIVE_PARAMS: tuple[str, ...] = (
    "live", "yes", "live_server", "live_timeout", "live_env", "live_allow_private", "live_out",
)


def live_options(command: F) -> F:
    """Add `--live`, `--yes` and the `--live-*` options to a command."""
    for option in reversed(_OPTIONS):
        command = option(command)
    return command


def _given(name: str) -> bool:
    try:
        source = click.get_current_context().get_parameter_source(name)
    except RuntimeError:
        return False
    return source is not None and source is not click.core.ParameterSource.DEFAULT


def live_settings(
    *,
    live: bool,
    yes: bool,
    live_server: tuple[str, ...],
    live_timeout: int,
    live_env: tuple[str, ...],
    live_allow_private: bool,
    live_out: str | None,
    verbose: bool = False,
) -> LiveOptions | None:
    """`LiveOptions` for a run with `--live`, None without it.

    Raises:
        click.UsageError: a companion option was given without `--live`.
    """
    if not live:
        given = [flag for flag, on in (
            ("--yes", yes), ("--live-server", bool(live_server)), ("--live-env", bool(live_env)),
            ("--live-allow-private", live_allow_private), ("--live-out", bool(live_out)),
            ("--live-timeout", _given("live_timeout")),
        ) if on]
        if given:
            raise click.UsageError(f"{', '.join(given)} only work together with --live")
        return None
    return LiveOptions(
        yes=yes,
        servers=tuple(live_server),
        timeout=live_timeout,
        env_names=tuple(live_env),
        allow_private=live_allow_private,
        out=live_out,
        verbose=verbose,
    )
