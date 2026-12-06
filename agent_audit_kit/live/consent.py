"""Per-server consent before `aak scan --live` starts a stdio server.

Starting a stdio server runs the program its config names, so each one is
started only after a yes. On a terminal, one question per server on stderr,
default No, after the facts a reviewer needs: the config file and line, the
server's name, its command line (an argument after a credential option is
masked, as finding evidence masks it), the temporary working directory, the
names (never the values) of the environment variables it gets and of those left
unset, whether its launcher downloads what it runs, and the malicious-release
feed the launch was checked against.

`--yes` answers yes for every server, for CI, and prints each one with its
command line before it starts. Without a terminal and without `--yes`, nothing
is started and every stdio server is reported skipped (AAK-LIVE-001).
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Sequence

import click

from agent_audit_kit.live.inventory import Plan, fetches
from agent_audit_kit.redaction import redact_evidence, shown_arg

NO_CONSENT = "it was not approved: without a terminal, --live starts a stdio server only with --yes"
DECLINED = "it was declined at the prompt"


def interactive() -> bool:
    """Whether a question can be asked: stdin and stderr are a terminal."""
    try:
        return sys.stdin.isatty() and sys.stderr.isatty()
    except (AttributeError, ValueError):
        return False


def shown_command(argv: Sequence[str]) -> str:
    """The command line as the prompt and the `--yes` line print it."""
    words = [str(shown_arg(list(argv), index)) for index in range(len(argv))]
    return redact_evidence(" ".join(words))


def describe(plan: Plan, *, cwd: str, passed: Sequence[str], unset: Sequence[str], feed_note: str) -> list[str]:
    """The lines shown before the question."""
    where = ", ".join(f"{d.config}:{d.line}" if d.line else d.config for d in plan.declared[:3])
    more = f" and {len(plan.declared) - 3} more" if len(plan.declared) > 3 else ""
    lines = [
        f"aak scan --live wants to start the MCP server {plan.name!r}",
        f"  declared in: {where}{more}",
        f"  command:     {shown_command(plan.argv)}",
        f"  working dir: {cwd} (new and empty, removed afterwards)",
        f"  environment: {', '.join(passed) or 'none'}",
    ]
    if unset:
        lines.append(f"  left unset:  {', '.join(unset)} (name one with --live-env to pass it)")
    lines.append(f"  downloads:   {fetches(plan.argv) or 'nothing the command line names'}")
    lines.append(f"  checked against {feed_note}")
    lines.append("  It is asked to list its tools, prompts and resources; no tool is called.")
    return lines


def approve(plan: Plan, *, yes: bool, ask: bool, lines: Sequence[str], echo: Callable[[str], None]) -> str | None:
    """None when the server may start, else the reason it may not."""
    if yes:
        echo(f"aak scan --live --yes: starting {plan.name!r}: {shown_command(plan.argv)}")
        return None
    if not ask:
        return NO_CONSENT
    for line in lines:
        echo(line)
    if click.confirm("Start it?", default=False, err=True):
        return None
    return DECLINED
