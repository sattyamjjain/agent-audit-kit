"""Findings from what servers listed under `aak scan --live`: the static rules' own checks, run on live lists.

- Each server's tools go through `tool_poisoning.check_server_tools`
  (AAK-POISON-001 to -006, the send-a-secret-to-a-URL arm of -002, and -008 on
  each tool's texts together), exactly as a config's inline `tools` do, and each description through
  `mcp_fhi.description_evidence` (AAK-MCP-FHI-001).
- Prompt and resource names and descriptions go through the same description
  checks (`tool_poisoning.check_server_texts`), named "prompt <name>" or
  "resource <name>"; a prompt's argument descriptions too.
- Each list's definitions go through `mcp_tool_schema.check_definitions` (a
  tool's schemas, AAK-MCP-SCHEMA-001 to -003; every item's icons,
  AAK-MCP-ICON-001), the server's own icons through
  `mcp_tool_schema.check_server_info`, and the `instructions` it gave through
  `tool_poisoning.check_server_instructions` (AAK-POISON-007 and -008), the last two
  prefixed with the method that returned them (`server/discover` or `initialize`).
- Tool names across servers, live and configured, go through
  `mcp_tool_names.near_duplicate_findings` (AAK-TOOL-NEAR-DUPLICATE-001), and,
  with `AAK_TOXIC_FLOW=1`, through `toxic_flow.with_live_tools`
  (AAK-TOXICFLOW-001).

Every finding is filed against the config file and line that declare the
server, and its evidence starts `[live <method> over <transport>, protocol
<version>]`. A finding the static scan already makes (same rule, file and
evidence once that prefix is taken off) is dropped by `drop_static_duplicates`,
so a tool both written in the config and listed live is reported once.

One static finding changes instead: AAK-MCP-001, INFO from the config alone, is
raised to CRITICAL for each server listed with no credential sent
(`raise_anonymous_no_auth`), keeping its file, line and fingerprint.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.scanners import mcp_fhi, mcp_tool_names, mcp_tool_schema, toxic_flow
from agent_audit_kit.scanners._helpers import make_finding
from agent_audit_kit.scanners.mcp_config import no_auth_evidence
from agent_audit_kit.scanners.tool_poisoning import check_server_instructions, check_server_texts, check_server_tools

if TYPE_CHECKING:
    from agent_audit_kit.live.inventory import Declared
    from agent_audit_kit.live.run import Outcome

_PREFIX_RE = re.compile(r"^\[live [^\]]{1,200}\] ")


def prefix(method: str, transport: str, version: str | None) -> str:
    """The evidence prefix of a finding from one live list."""
    return f"[live {method} over {transport}, protocol {version or 'unknown'}] "


def _placed(finding: Finding, declared: Declared, lead: str) -> Finding:
    finding.file_path = declared.config
    finding.line_number = declared.line
    finding.evidence = lead + (finding.evidence or "")
    return finding


def _texts(items: Sequence[Any], with_arguments: bool) -> list[tuple[str, str]]:
    """`(name, description)` pairs of prompts or resources, a prompt's arguments as `<name>/arg:<arg>`."""
    texts: list[tuple[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("uri") or "<unnamed>")
        description = item.get("description")
        texts.append((name, description if isinstance(description, str) else ""))
        arguments = item.get("arguments") if with_arguments else None
        for argument in arguments if isinstance(arguments, list) else ():
            if isinstance(argument, dict) and isinstance(argument.get("description"), str):
                texts.append((f"{name}/arg:{argument.get('name', '?')}", argument["description"]))
    return texts


def server_findings(outcome: Outcome, suffixes: list[str] | None = None) -> list[Finding]:
    """The per-server checks on one listed server, once per config that declares it."""
    found: list[Finding] = []
    transport, version = outcome.plan.transport, outcome.version
    for declared in outcome.plan.declared:
        tools_lead = prefix("tools/list", transport, version)
        for finding in check_server_tools(declared.name, outcome.tools, declared.config):
            found.append(_placed(finding, declared, tools_lead))
        for tool in outcome.tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("description"), str):
                continue
            evidence = mcp_fhi.description_evidence(tool["description"], suffixes)
            if evidence is not None:
                subject = f"Server '{declared.name}', tool '{tool.get('name', '<unnamed>')}': "
                found.append(make_finding("AAK-MCP-FHI-001", declared.config, tools_lead + subject + evidence,
                                          declared.line))
        for kind, method, items, arguments in (
            ("prompt", "prompts/list", outcome.prompts, True),
            ("resource", "resources/list", outcome.resources, False),
        ):
            lead = prefix(method, transport, version)
            for finding in check_server_texts(declared.name, kind, _texts(items, arguments), declared.config):
                found.append(_placed(finding, declared, lead))
        for kind, method, items in (("tool", "tools/list", outcome.tools), ("prompt", "prompts/list", outcome.prompts),
                                    ("resource", "resources/list", outcome.resources)):
            lead = prefix(method, transport, version)
            for finding in mcp_tool_schema.check_definitions(declared.name, kind, items, declared.config):
                found.append(_placed(finding, declared, lead))
        lead = prefix("server/discover" if outcome.modern else "initialize", transport, version)
        server_level = mcp_tool_schema.check_server_info(declared.name, outcome.server_info, declared.config)
        if outcome.instructions:
            server_level += check_server_instructions(declared.name, outcome.instructions, declared.config)
        for finding in server_level:
            found.append(_placed(finding, declared, lead))
    return found


def cross_server_findings(
    project_root: Path, outcomes: Iterable[Outcome], *, include_user_config: bool, surface_scope: str,
) -> list[Finding]:
    """AAK-TOOL-NEAR-DUPLICATE-001 and (opt-in) AAK-TOXICFLOW-001 with the live tools joined in."""
    live: list[tuple[str, str, str]] = []
    lines: dict[tuple[str, str], int | None] = {}
    origins: dict[str, str] = {}
    for outcome in outcomes:
        for declared in outcome.plan.declared:
            lines.setdefault((declared.config, declared.name), declared.line)
            for tool in outcome.tools:
                name = tool.get("name") if isinstance(tool, dict) else None
                if isinstance(name, str) and name:
                    live.append((declared.config, declared.name, name))
                    origins.setdefault(name, declared.config)
    if not live:
        return []
    static = mcp_tool_names.tool_entries(
        project_root, None, include_user_config=include_user_config, surface_scope=surface_scope,
    )
    only = frozenset((server, name) for _config, server, name in live)
    found: list[Finding] = []
    for finding in mcp_tool_names.near_duplicate_findings(sorted(set(static) | set(live)), only):
        finding.evidence = "[live tools/list] " + (finding.evidence or "")
        found.append(finding)
    if surface_scope == "project":
        for finding in toxic_flow.with_live_tools(project_root, origins):
            finding.evidence = "[live tools/list] " + (finding.evidence or "")
            found.append(finding)
    return found


NO_AUTH_RULE_ID = "AAK-MCP-001"


def raise_anonymous_no_auth(static: Sequence[Finding], outcomes: Iterable[Outcome]) -> tuple[list[Finding], int]:
    """`static` with AAK-MCP-001 raised to CRITICAL where `--live` got in with no credential.

    AAK-MCP-001 reports a remote server whose config entry declares no
    credential, at INFO: a server that follows the MCP authorization spec has
    none in the config either, and answers an anonymous client with 401. A
    server `--live` listed with no credential sent (`Outcome.anonymous`) let an
    anonymous client in, so the finding for each declaration of it (same file,
    server name and URL, matched by `mcp_config.no_auth_evidence`) becomes
    CRITICAL, its evidence prefixed with the method that answered and the
    number of tools listed. The finding keeps its file, line and title, so its
    fingerprints, its baseline key and its code-scanning alert stay the same.

    Returns:
        The findings, in order, and how many were raised.
    """
    leads: dict[tuple[str, str], str] = {}
    for outcome in outcomes:
        if not outcome.anonymous:
            continue
        method = "server/discover" if outcome.modern else "initialize"
        lead = (prefix(method, outcome.plan.transport, outcome.version)
                + f"listed with no credential sent ({len(outcome.tools)} tools): ")
        for declared in outcome.plan.declared:
            key = (declared.config, redact_evidence(no_auth_evidence(declared.name, declared.server)))
            leads.setdefault(key, lead)
    raised = 0
    found: list[Finding] = []
    for finding in static:
        opening = leads.get((finding.file_path, finding.evidence or "")) if finding.rule_id == NO_AUTH_RULE_ID else None
        if opening is None or finding.severity is Severity.CRITICAL:
            found.append(finding)
            continue
        found.append(dataclasses.replace(finding, severity=Severity.CRITICAL, evidence=opening + (finding.evidence or "")))
        raised += 1
    return found, raised


def unprefixed(evidence: str) -> str:
    """A live finding's evidence without its `[live ...]` prefix."""
    return _PREFIX_RE.sub("", evidence, count=1)


def drop_static_duplicates(live: Sequence[Finding], static: Iterable[Finding]) -> list[Finding]:
    """`live` less each finding the static scan already made, and less repeats."""
    seen = {(f.rule_id, f.file_path, f.evidence) for f in static}
    kept: list[Finding] = []
    for finding in live:
        key = (finding.rule_id, finding.file_path, unprefixed(finding.evidence or ""))
        if key in seen:
            continue
        seen.add(key)
        kept.append(finding)
    return kept


def filtered(findings: Iterable[Finding], *, rules: Sequence[str], exclude_rules: Sequence[str],
             ignore_paths: Sequence[str], keep: frozenset[str]) -> list[Finding]:
    """The `--rules`, `--exclude-rules` and `ignore_paths` filters, as `engine.run_scan`
    applies them to scanner findings; a rule in `keep` (the INCOMPLETE ids) survives
    the rule filters."""
    prefixes = tuple(p.rstrip("/") for p in ignore_paths if p)
    active = set(rules)
    excluded = set(exclude_rules)
    kept: list[Finding] = []
    for finding in findings:
        if finding.rule_id not in keep and ((active and finding.rule_id not in active) or finding.rule_id in excluded):
            continue
        path = finding.file_path or ""
        path = path[2:] if path.startswith("./") else path
        if any(path == p or path.startswith(p + "/") for p in prefixes):
            continue
        kept.append(finding)
    return kept
