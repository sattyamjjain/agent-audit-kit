"""One `--live` run: plan the servers, ask, start or connect, list, stop, report.

Servers are taken one after another, at most `MAX_SERVERS` per run, each with
`LiveOptions.timeout` seconds from its start to its last list. A stdio server
gets a new temporary directory as its working directory, removed afterwards,
and the environment `inventory.stdio_env` builds; it starts only after
`consent.approve`. An https server is contacted without asking: nothing runs on
this machine, and nothing of the user's is sent.

What comes back (`LiveReport`): one `Outcome` per distinct launch, the
findings (AAK-LIVE-001 for a server not contacted, AAK-LIVE-002 for one not
listed to the end, and the static rules' checks on what was listed), the tool
texts `--llm-scan` reads, the tools `aak pin --live` records, and the `live-v1`
snapshot `--live-out` writes.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_audit_kit import __version__
from agent_audit_kit._programs import find_program, path_extensions
from agent_audit_kit.live import consent, findings as live_findings, inventory
from agent_audit_kit.live.guard import LiveProtocolError
from agent_audit_kit.live.http import HttpTransport
from agent_audit_kit.live.inventory import HTTP, STDIO, Plan
from agent_audit_kit.live.options import LiveOptions
from agent_audit_kit.live.session import Deadline, Failed, Skipped, list_server
from agent_audit_kit.live.stdio import StdioChannel
from agent_audit_kit.models import LIVE_INCOMPLETE_RULE_ID, Finding
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.scanners._helpers import make_finding

#: Servers contacted per run, and what one server may send in all.
MAX_SERVERS = 50
MAX_SERVER_BYTES = 16 * 1024 * 1024
SKIP_RULE_ID = "AAK-LIVE-001"
GAP_RULE_ID = LIVE_INCOMPLETE_RULE_ID
SCHEMA_VERSION = "live-v1"
#: How much of a failed stdio server's stderr `-v` prints.
STDERR_SHOWN = 2000

LISTED = "listed"
PARTIAL = "partial"
SKIPPED = "skipped"
FAILED = "failed"


@dataclass
class Outcome:
    """What happened to one planned launch."""

    plan: Plan
    status: str
    reason: str = ""
    version: str | None = None
    modern: bool = False
    server_info: Any = None
    tools: list[Any] = field(default_factory=list)
    prompts: list[Any] = field(default_factory=list)
    resources: list[Any] = field(default_factory=list)
    cut: list[str] = field(default_factory=list)
    stderr: str = ""
    instructions: str | None = None
    #: Listed over Streamable HTTP with no credential sent (`_anonymous`): the
    #: case that raises the server's AAK-MCP-001 finding to CRITICAL.
    anonymous: bool = False

    @property
    def listed(self) -> bool:
        return self.status in (LISTED, PARTIAL)

    @property
    def tools_complete(self) -> bool:
        return self.listed and not any(reason.startswith("tools/list") for reason in self.cut)


@dataclass
class LiveReport:
    outcomes: list[Outcome]
    findings: list[Finding]
    feed_note: str = ""

    def tools_by_server(self, *, complete: bool) -> dict[str, list[Any]]:
        """Server name to the tools it listed: only lists read to the end, or only cut ones."""
        found: dict[str, list[Any]] = {}
        for outcome in self.outcomes:
            if outcome.listed and outcome.tools_complete == complete:
                for declared in outcome.plan.declared:
                    found.setdefault(declared.name, list(outcome.tools))
        return found

    def tool_texts(self) -> list[Any]:
        """The listed tools as `--llm-scan` reads them (`llm_scan.live_tool_text`)."""
        from agent_audit_kit.llm_scan import live_tool_text

        texts = []
        for outcome in self.outcomes:
            for declared in outcome.plan.declared if outcome.listed else ():
                for tool in outcome.tools:
                    text = live_tool_text(tool, declared.config, declared.line, declared.name)
                    if text is not None:
                        texts.append(text)
        return texts

    def summary(self) -> str:
        if not self.outcomes:
            return "Live: the MCP configs declare no server to list."
        listed = [o for o in self.outcomes if o.status == LISTED]
        count = {s: sum(1 for o in self.outcomes if o.status == s) for s in (SKIPPED, FAILED, PARTIAL)}
        tools = sum(len(o.tools) for o in self.outcomes)
        prompts = sum(len(o.prompts) for o in self.outcomes)
        resources = sum(len(o.resources) for o in self.outcomes)
        return (
            f"Live: {len(listed)} of {len(self.outcomes)} server(s) listed ({tools} tools, {prompts} prompts, "
            f"{resources} resources); {count[SKIPPED]} not contacted (AAK-LIVE-001, shown at --severity info); "
            f"{count[FAILED] + count[PARTIAL]} not listed to the end (AAK-LIVE-002)."
        )

    def stderr_lines(self, verbose: bool) -> list[str]:
        lines = [self.summary()]
        for outcome in self.outcomes:
            if outcome.status in (FAILED, PARTIAL):
                lines.append(f"  {outcome.plan.name}: {outcome.reason}")
            elif outcome.status == SKIPPED and verbose:
                lines.append(f"  {outcome.plan.name}: not contacted: {outcome.reason}")
            if verbose and outcome.stderr and outcome.status in (FAILED, PARTIAL):
                tail = redact_evidence(outcome.stderr[-STDERR_SHOWN:])
                lines.append(f"  --- the end of {outcome.plan.name}'s stderr ---")
                lines.extend(f"  | {line}" for line in tail.splitlines())
        return lines

    def snapshot(self) -> dict[str, Any]:
        """The `live-v1` document `--live-out` writes (schema/live-v1.schema.json)."""
        servers = []
        for outcome in self.outcomes:
            first = outcome.plan.first
            servers.append({
                "name": first.name,
                "config": first.config,
                "line": first.line,
                "alsoDeclaredIn": [
                    f"{d.config}:{d.line}" if d.line else d.config for d in outcome.plan.declared[1:]
                ],
                "transport": outcome.plan.transport or None,
                "status": outcome.status,
                "reason": outcome.reason,
                "protocolVersion": outcome.version,
                "serverInfo": outcome.server_info if isinstance(outcome.server_info, dict) else None,
                "instructions": outcome.instructions,
                "tools": outcome.tools,
                "prompts": outcome.prompts,
                "resources": outcome.resources,
            })
        return {
            "schemaVersion": SCHEMA_VERSION,
            "tool": {"name": "agent-audit-kit", "version": __version__},
            "servers": servers,
        }


def _stderr(text: str) -> None:
    sys.stderr.write(text + "\n")


def _feed_note(feed: Any) -> str:
    origin = getattr(feed, "origin", "bundled")
    generated = getattr(feed, "generated_at", "unknown")
    return f"the {origin} malicious-release feed generated {generated}"


def run_live(
    project_root: Path,
    options: LiveOptions,
    *,
    include_user_config: bool = False,
    surface_scope: str = "project",
    echo: Callable[[str], None] = _stderr,
    ask: bool | None = None,
) -> LiveReport:
    """List every configured server the options allow, one after another."""
    from agent_audit_kit.malicious_feed import load_feed

    feed = load_feed()
    declared = inventory.declared_servers(
        project_root, include_user_config=include_user_config, surface_scope=surface_scope,
    )
    names = {d.name for d in declared}
    for wanted in options.servers:
        if wanted not in names:
            echo(f"aak --live: --live-server {wanted!r} matches no configured server")
    plans = inventory.plan(declared, only=options.servers, feed=feed)
    interactive = consent.interactive() if ask is None else ask
    note = _feed_note(feed)
    outcomes: list[Outcome] = []
    contacted = 0
    for plan in plans:
        if plan.skip:
            outcomes.append(Outcome(plan, SKIPPED, plan.skip))
            continue
        if contacted >= MAX_SERVERS:
            outcomes.append(Outcome(plan, FAILED, f"the run's {MAX_SERVERS}-server cap was reached"))
            continue
        outcome = _contact(plan, options, interactive=interactive, echo=echo, feed_note=note)
        if outcome.status != SKIPPED or plan.transport == HTTP:
            contacted += 1
        outcomes.append(outcome)
    found = _gap_findings(outcomes)
    suffixes = _suffixes()
    for outcome in outcomes:
        if outcome.listed:
            found.extend(live_findings.server_findings(outcome, suffixes))
    found.extend(live_findings.cross_server_findings(
        project_root, outcomes, include_user_config=include_user_config, surface_scope=surface_scope,
    ))
    return LiveReport(outcomes, found, note)


def _suffixes() -> list[str]:
    from agent_audit_kit.scanners.mcp_fhi import _load_suffixes

    return _load_suffixes()


def _gap_findings(outcomes: list[Outcome]) -> list[Finding]:
    found: list[Finding] = []
    for outcome in outcomes:
        transport = outcome.plan.transport or "not started"
        for declared in outcome.plan.declared:
            who = f"Server '{declared.name}' ({transport})"
            if outcome.status == SKIPPED:
                found.append(make_finding(SKIP_RULE_ID, declared.config, f"{who}: not contacted: {outcome.reason}",
                                          declared.line))
            elif outcome.status == FAILED:
                found.append(make_finding(GAP_RULE_ID, declared.config, f"{who}: not listed: {outcome.reason}",
                                          declared.line))
            elif outcome.status == PARTIAL:
                found.append(make_finding(GAP_RULE_ID, declared.config,
                                          f"{who}: listed in part: {outcome.reason}", declared.line))
    return found


def _contact(plan: Plan, options: LiveOptions, *, interactive: bool, echo: Callable[[str], None],
             feed_note: str) -> Outcome:
    if plan.transport == STDIO:
        return _start_stdio(plan, options, interactive=interactive, echo=echo, feed_note=feed_note)
    headers, _left_out = inventory.http_headers(plan.first.server, options.env_names)
    outcome = _list(plan, options, lambda: _http_transport(plan, options, headers))
    outcome.anonymous = outcome.listed and _anonymous(plan.url, headers)
    return outcome


def _anonymous(url: str, headers: dict[str, str]) -> bool:
    """Whether a listing over this URL with these headers sent no credential.

    No config header went out (none, whatever its name: an unrecognised one can
    carry a credential too), the URL holds no `${NAME}` reference (one named by
    `--live-env` may expand to a token), and evidence redaction masks nothing in
    it (a userinfo password, a credential-named query parameter, a known token
    format). An opaque token in the URL's path is not recognised.
    """
    return not headers and not inventory.has_reference(url) and redact_evidence(url) == url


def _http_transport(plan: Plan, options: LiveOptions, headers: dict[str, str]) -> HttpTransport:
    url = inventory.url_references(plan.url, options.env_names)
    if url is None:
        raise Skipped("its URL holds a ${NAME} not named by --live-env")
    return HttpTransport(url, headers, allow_private=options.allow_private, max_bytes=MAX_SERVER_BYTES)


def _start_stdio(plan: Plan, options: LiveOptions, *, interactive: bool, echo: Callable[[str], None],
                 feed_note: str) -> Outcome:
    env, passed, unset = inventory.stdio_env(plan.first.server, options.env_names)
    program = plan.argv[0]
    if not os.path.isabs(program) and ("/" in program or "\\" in program):
        return Outcome(plan, FAILED, f"its command {program!r} is a relative path, and a live server runs in a "
                                     "temporary directory")
    resolved = find_program(program, path=env.get("PATH"), extensions=path_extensions())
    if resolved is None:
        return Outcome(plan, FAILED, f"its command {program!r} was not found on PATH")
    workdir = tempfile.mkdtemp(prefix="aak-live-")
    try:
        lines = consent.describe(plan, cwd=workdir, passed=passed, unset=unset, feed_note=feed_note)
        refused = consent.approve(plan, yes=options.yes, ask=interactive, lines=lines, echo=echo)
        if refused is not None:
            return Outcome(plan, SKIPPED, refused)
        argv = [resolved, *plan.argv[1:]]
        return _list(plan, options, lambda: StdioChannel(argv, cwd=workdir, env=env, max_bytes=MAX_SERVER_BYTES))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _list(plan: Plan, options: LiveOptions, open_transport: Callable[[], Any]) -> Outcome:
    transport: Any = None
    try:
        deadline = Deadline(options.timeout)
        transport = open_transport()
        listing = list_server(transport, deadline)
        outcome = Outcome(
            plan, PARTIAL if listing.cut else LISTED, "; ".join(listing.cut), listing.version, listing.modern,
            listing.server_info, listing.tools, listing.prompts, listing.resources, listing.cut,
            instructions=listing.instructions,
        )
    except Skipped as exc:
        outcome = Outcome(plan, SKIPPED, str(exc))
    except Failed as exc:
        outcome = Outcome(plan, FAILED, str(exc))
    except LiveProtocolError:
        raise  # the send guard refused a message: a bug in AAK, never a server's verdict
    except Exception as exc:  # a bug in the client must not end the scan or pass as a listing
        outcome = Outcome(plan, FAILED, f"the live client raised {type(exc).__name__}: {exc}")
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:  # noqa: BLE001 (stopping is best effort; the outcome stands)
                pass
    # Read after the stop, which waits for the stderr reader, so the last lines are in.
    outcome.stderr = _tail(transport)
    return outcome


def _tail(transport: Any) -> str:
    getter = getattr(transport, "stderr_tail", None)
    try:
        return getter() if callable(getter) else ""
    except Exception:  # noqa: BLE001
        return ""
