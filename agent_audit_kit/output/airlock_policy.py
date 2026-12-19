"""The starter agent-airlock policy `aak scan --airlock-policy-out FILE` writes.

agent-airlock (https://github.com/sattyamjjain/agent-airlock) enforces a policy file
around an agent's tool calls at run time. This module turns a scan's findings into a
first `policy_v1` file for it, in TOML: a JSON policy may hold no comment key, and
agent-airlock picks the format by the file's suffix.

What it writes only refuses or tightens. It never allows a tool or a server
(kb/decisions/2026-12-19-airlock-policy-never-allows.md): `allowed_tools` is always
empty and `default_deny` always true, so agent-airlock refuses every tool until the
user lists the ones they trust, and every other entry is a deny. `render` is the one
writer and can produce no other key; `verify` parses what it wrote and refuses any
key or value outside that shape, and `write_new` writes nothing `verify` refused.

What maps (`build`):

- a finding whose evidence names one tool, as the tool-description checks word it
  (`Server 'S', tool 'T': ...`, `Server 'S', tool name 'T': ...`,
  `Server-card tool 'T' ...`, also behind `--live`'s `[live ...]` lead): `denied_tools`
  gets T with its glob characters escaped, so the pattern matches that name alone;
- `SHELL_RULES`: a `[shell_command_policy]` table whose `default` is `"deny"`, and
  `PROCESS_SHELL` in `[capability_policy] denied`;
- the SSRF rules (`NETWORK_RULE_PREFIXES`): `NETWORK_HTTP` and `NETWORK_ARBITRARY` in
  `[capability_policy] denied`;
- a finding whose evidence opens with a server's name: a comment, since policy_v1
  has no server list;
- anything else: a comment that counts it by rule id.

A name or path from the scanned project is written escaped to printable ASCII, so
nothing in a scanned file can end a comment or a string and add a key of its own.
"""

from __future__ import annotations

import ast
import os
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from agent_audit_kit.models import INCOMPLETE_RULE_IDS, Finding
from agent_audit_kit.scanners.tool_poisoning import _PARAM_SCHEMA_KEYS

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on the 3.9 and 3.10 legs
    import tomli as tomllib

__all__ = [
    "AIRLOCK_RELEASE",
    "DENIABLE_CAPABILITIES",
    "DOCS_URL",
    "AllowEntryError",
    "NETWORK_RULE_PREFIXES",
    "SHELL_RULES",
    "StarterPolicy",
    "build",
    "render",
    "verify",
    "write_new",
]

#: The agent-airlock release whose `policy_v1` schema the file is checked against
#: (tests/fixtures/airlock/policy_v1.schema.json, pinned by SHA-256 in the tests).
AIRLOCK_RELEASE = "v1.3.5"

DOCS_URL = "https://sattyamjjain.github.io/agent-audit-kit/docs/how-to/airlock-starter-policy/"

#: Rules whose finding means an agent's config lets a shell command run with no
#: human's approval, or a tool hands the model's input to a shell. A server's launch
#: line is not a tool call, so the stdio launcher rules are not here.
SHELL_RULES: frozenset[str] = frozenset({
    # the client's config approves commands without asking
    "AAK-CODEX-001",
    "AAK-PERM-ASK-BYPASS-001",
    "AAK-PERM-AUTOAPPROVE-001",
    "AAK-TRUST-003",
    "AAK-TRUST-011",
    # a tool handler runs the model's argument in a shell
    "AAK-MCP-TOOL-ARG-OSCMD-001",
    "AAK-SHELL-DEFAULT-PROFILE-001",
    "AAK-SHELL-QUOTED-INTERP-001",
})

#: Rule-id prefixes of the SSRF rules: a tool fetches a URL the model chose.
NETWORK_RULE_PREFIXES: tuple[str, ...] = ("AAK-SSRF-", "AAK-MCP-SSRF-", "AAK-LANGCHAIN-SSRF-")

_SHELL_CAPABILITIES = ("PROCESS_SHELL",)
_NETWORK_CAPABILITIES = ("NETWORK_ARBITRARY", "NETWORK_HTTP")
#: The capabilities `[capability_policy] denied` may name, in the order written.
DENIABLE_CAPABILITIES: tuple[str, ...] = (*_NETWORK_CAPABILITIES, *_SHELL_CAPABILITIES)

#: The most findings named above one entry; the rest are counted.
_REASONS_SHOWN = 3

_PY_LITERAL = r"""(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")"""
_LIVE_LEAD = re.compile(r"\[live [^\]\n]*\] ")
_TOOL_LABEL = re.compile(r"Server '[^']*', tool '(?P<raw>[^']*)': ")
_TOOL_NAME = re.compile(rf"Server {_PY_LITERAL}, tool name (?P<literal>{_PY_LITERAL}): ", re.DOTALL)
_CARD_TOOL = re.compile(r"Server-card tool '(?P<raw>[^']*)' description is poisoned")
_SERVER = re.compile(r"[Ss]erver(?: key)? '(?P<raw>[^'\n]*)'")
#: The name the tool-description checks file a tool without one under.
_UNNAMED = "<unnamed>"


@dataclass
class StarterPolicy:
    """What a scan's findings come to, before it is written.

    Attributes:
        denied_tools: tool name (as the tool has it, unescaped) -> the findings behind it.
        denied_capabilities: capability name -> the findings behind it.
        shell: the findings that turn on `[shell_command_policy]`.
        servers: server name -> the findings that name it (a comment only).
        unmapped: rule id -> how many findings map to nothing here.
        incomplete: the INCOMPLETE rule ids the run reported (what it did not read).
    """

    denied_tools: dict[str, list[Finding]] = field(default_factory=dict)
    denied_capabilities: dict[str, list[Finding]] = field(default_factory=dict)
    shell: list[Finding] = field(default_factory=list)
    servers: dict[str, list[Finding]] = field(default_factory=dict)
    unmapped: dict[str, int] = field(default_factory=dict)
    incomplete: list[str] = field(default_factory=list)


def build(findings: Iterable[Finding]) -> StarterPolicy:
    """Map the findings a report lists to deny entries and comments.

    Args:
        findings: the run's open findings at or above its floor
            (`output._common.reported`), suppressed ones already out.

    Returns:
        The entries and comments `render` writes.
    """
    policy = StarterPolicy()
    for finding in findings:
        if finding.rule_id in INCOMPLETE_RULE_IDS:
            if finding.rule_id not in policy.incomplete:
                policy.incomplete.append(finding.rule_id)
            continue
        evidence = finding.evidence or ""
        lead = _LIVE_LEAD.match(evidence)
        if lead is not None:
            evidence = evidence[lead.end():]
        mapped = False
        tool = _tool_name(evidence)
        if tool is not None:
            policy.denied_tools.setdefault(tool, []).append(finding)
            mapped = True
        if finding.rule_id in SHELL_RULES:
            policy.shell.append(finding)
            mapped = True
        capabilities = _capabilities(finding.rule_id)
        for capability in capabilities:
            policy.denied_capabilities.setdefault(capability, []).append(finding)
        server = _SERVER.match(evidence)
        if server is not None:
            policy.servers.setdefault(server.group("raw"), []).append(finding)
        if not (mapped or capabilities or server is not None):
            policy.unmapped[finding.rule_id] = policy.unmapped.get(finding.rule_id, 0) + 1
    return policy


def _capabilities(rule_id: str) -> tuple[str, ...]:
    if rule_id in SHELL_RULES:
        return _SHELL_CAPABILITIES
    if rule_id.startswith(NETWORK_RULE_PREFIXES):
        return _NETWORK_CAPABILITIES
    return ()


def _tool_name(evidence: str) -> str | None:
    """The one tool the evidence names, or None.

    A name the checks write between plain quotes cannot hold a quote, so a name with
    one does not match and is not denied. A label for a schema's or a
    parameter's description (`T/inputSchema`, `T/param:x`) is the tool T.
    """
    found = _TOOL_LABEL.match(evidence) or _CARD_TOOL.match(evidence)
    if found is not None:
        name = found.group("raw")
        if "/param:" in name:
            name = name.split("/param:", 1)[0]
        for key in _PARAM_SCHEMA_KEYS:
            if name.endswith(f"/{key}"):
                name = name[: -len(key) - 1]
                break
    else:
        literal = _TOOL_NAME.match(evidence)
        if literal is None:
            return None
        try:
            parsed = ast.literal_eval(literal.group("literal"))
        except (ValueError, SyntaxError):
            return None
        if not isinstance(parsed, str):
            return None
        name = parsed
    if not name or name == _UNNAMED or _toml_string(name) is None:
        return None
    return name


def _escaped(text: str, quote: bool) -> str | None:
    """`text` as printable ASCII: a backslash, a double quote (with `quote`) and every
    other character outside 0x20-0x7E as a TOML escape. None when it holds a
    surrogate, which no TOML string can carry."""
    out: list[str] = []
    for char in text:
        code = ord(char)
        if char == "\\" or (quote and char == '"'):
            out.append("\\" + char)
        elif 0x20 <= code <= 0x7E:
            out.append(char)
        elif 0xD800 <= code <= 0xDFFF:
            if quote:
                return None
            out.append(f"\\u{code:04X}")
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04X}")
        else:
            out.append(f"\\U{code:08X}")
    return "".join(out)


def _toml_string(text: str) -> str | None:
    escaped = _escaped(text, quote=True)
    return None if escaped is None else f'"{escaped}"'


def _comment(text: str) -> str:
    return _escaped(text, quote=False) or ""  # never None without `quote`


def _glob_literal(name: str) -> str:
    """A pattern `fnmatch` (what agent-airlock matches tool names with) matches to
    `name` alone: `*`, `?` and `[` each in a one-character class."""
    return "".join(f"[{char}]" if char in "*?[" else char for char in name)


def _where(finding: Finding) -> str:
    line = f":{finding.line_number}" if finding.line_number else ""
    return f"{finding.rule_id} ({finding.severity.name}) at {_comment(finding.file_path or '?')}{line}"


def _reasons(findings: list[Finding], indent: str = "") -> list[str]:
    """Comment lines naming the findings behind one entry, worst first, each once."""
    unique = list({id(f): f for f in findings}.values())
    ordered = sorted(unique, key=lambda f: (-f.severity.numeric(), f.rule_id, f.file_path or "", f.line_number or 0))
    lines = [f"{indent}# {_where(f)}" for f in ordered[:_REASONS_SHOWN]]
    if len(ordered) > _REASONS_SHOWN:
        lines.append(f"{indent}# and {len(ordered) - _REASONS_SHOWN} more")
    return lines


def _header(version: str, incomplete: list[str]) -> list[str]:
    lines = [
        f"# Starter agent-airlock policy from `aak scan` (AgentAuditKit {version}).",
        "#",
        "# It only refuses or tightens: it allows no tool and no server. allowed_tools is",
        "# empty and default_deny is true, so agent-airlock refuses every tool until you",
        "# list the ones you trust in allowed_tools. A tool in denied_tools stays refused",
        "# after that, because the deny list wins over the allowlist.",
        "#",
        "# A starting point, not a review: it holds only what the scan's findings map to,",
        "# and many findings map to nothing. What maps, and the limits:",
        f"# {DOCS_URL}",
        f"# Written for agent-airlock's policy_v1 schema ({AIRLOCK_RELEASE}). `airlock policy",
        "# check FILE` is the authority on what this file means.",
    ]
    if incomplete:
        lines += [
            "#",
            f"# The scan was INCOMPLETE ({', '.join(sorted(incomplete))}): what it could not",
            "# read is not reflected here.",
        ]
    return lines


def render(policy: StarterPolicy, version: str) -> str:
    """The policy file's text. The only keys it writes are the ones below."""
    lines = [*_header(version, policy.incomplete), "", "schema_version = 1", "default_deny = true",
             "allowed_tools = []"]
    if policy.denied_tools:
        lines.append("denied_tools = [")
        for name in sorted(policy.denied_tools):
            lines.extend(_reasons(policy.denied_tools[name], indent="  "))
            lines.append(f"  {_toml_string(_glob_literal(name))},")
        lines.append("]")
    if policy.servers:
        lines += ["", "# Servers the scan flagged. policy_v1 has no server list, so remove, pin or",
                  "# replace them in the client's config:"]
        for name in sorted(policy.servers):
            rules = sorted({f.rule_id for f in policy.servers[name]})
            lines.append(f"#   '{_comment(name)}': {', '.join(rules)}")
    if policy.unmapped:
        lines += ["", "# Findings with no entry here (the scan's report has each one):"]
        lines += [f"#   {rule}: {count}" for rule, count in sorted(policy.unmapped.items())]
    if policy.denied_capabilities:
        lines += ["", "[capability_policy]"]
        lines += _reasons([f for c in DENIABLE_CAPABILITIES for f in policy.denied_capabilities.get(c, [])])
        denied = ", ".join('"' + c + '"' for c in DENIABLE_CAPABILITIES if c in policy.denied_capabilities)
        lines.append(f"denied = [{denied}]")
    if policy.shell:
        lines += ["", "[shell_command_policy]", *_reasons(policy.shell), 'default = "deny"']
    return "\n".join(lines) + "\n"


class AllowEntryError(ValueError):
    """A starter policy that holds a key or value beyond deny entries and the empty allowlist."""


_ROOT_KEYS = frozenset({
    "schema_version", "default_deny", "allowed_tools", "denied_tools", "capability_policy", "shell_command_policy",
})


def verify(text: str) -> None:
    """Refuse a policy text that could allow anything.

    The root may hold only `schema_version = 1`, `default_deny = true`, the empty
    `allowed_tools`, a `denied_tools` list of strings, `[capability_policy]` with only
    `denied` naming `DENIABLE_CAPABILITIES`, and `[shell_command_policy]` with only
    `default = "deny"`.

    Raises:
        AllowEntryError: anything else, or text that does not parse.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise AllowEntryError(f"the starter policy does not parse: {exc}") from None
    problems = [f"unexpected key {key!r}" for key in sorted(set(data) - _ROOT_KEYS)]
    version = data.get("schema_version")
    if type(version) is not int or version != 1 or data.get("default_deny") is not True \
            or data.get("allowed_tools") != []:
        problems.append("schema_version must be 1, default_deny true and allowed_tools empty")
    denied = data.get("denied_tools", [])
    if not isinstance(denied, list) or not all(isinstance(item, str) for item in denied):
        problems.append("denied_tools must be a list of strings")
    capability = data.get("capability_policy", {"denied": []})
    if (not isinstance(capability, dict) or set(capability) != {"denied"}
            or not isinstance(capability["denied"], list)
            or not all(item in DENIABLE_CAPABILITIES for item in capability["denied"])):
        problems.append("capability_policy may hold only denied, naming deniable capabilities")
    if data.get("shell_command_policy", {"default": "deny"}) != {"default": "deny"}:
        problems.append('shell_command_policy may hold only default = "deny"')
    if problems:
        raise AllowEntryError("; ".join(problems))


def write_new(target: Path, text: str) -> None:
    """Write `text` to `target`, a file that must not exist yet.

    A starter policy is meant to be edited, so an existing file (a link included) is
    never overwritten. The file is created readable by all and writable by its owner
    only, since agent-airlock refuses on POSIX a policy file group or others can write.

    Raises:
        AllowEntryError: `verify` refused the text; nothing is written.
        FileExistsError: `target` exists.
        OSError: the file could not be written.
    """
    verify(text)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags, 0o644)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(text.encode("ascii"))
    except BaseException:
        os.unlink(target)  # the file this call created, never one that was there
        raise
