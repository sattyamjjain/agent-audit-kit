"""MCP tool schemas and icons, judged against the 2025-11-25 and 2026-07-28 specification.

* AAK-MCP-SCHEMA-001. Tool schemas are JSON Schema 2020-12, and clients "MUST NOT
  automatically dereference `$ref` values that resolve to a network URI" (SEP-2106).
  A schema that holds one, a `$ref` or `$dynamicRef` to an `http(s)` URI, a
  network-path reference (`//host/...`), or a relative reference under an `$id` that
  names an `http(s)` base, hands every client the choice of fetching it.
* AAK-MCP-SCHEMA-002. `x-mcp-header` on a parameter mirrors its value into an
  `Mcp-Param-{name}` HTTP header, which proxies, gateways and their logs read, and
  "Server developers SHOULD NOT mark sensitive parameters (passwords, API keys,
  tokens, PII)". A parameter whose name, description or header name says it holds a
  secret or personal data is reported.
* AAK-MCP-SCHEMA-004 and -005. An `x-mcp-header` value "MUST NOT be empty", "MUST
  match HTTP field-name token syntax (`1*tchar`)" and "MUST NOT contain control
  characters" (004); it "MUST be case-insensitively unique", sits only on a
  `string`, `integer` or `boolean` parameter, and only on one "statically
  reachable" from the root through `properties` keys alone (005). Clients "MUST
  reject tool definitions" that break them; 004 is the one a client that does not
  would turn into an injected header. Read in `inputSchema` only, where the
  annotation is defined.
* AAK-MCP-SCHEMA-003. Implementations "SHOULD apply reasonable bounds" on schema
  composition. A schema nested more than `MAX_DEPTH` subschemas deep, or holding more
  than `MAX_SUBSCHEMAS` subschemas under `anyOf`, `oneOf`, `allOf`, `if`, `then`,
  `else` and `$defs`, is reported (LOW: the numbers are AAK's).
* AAK-MCP-ICON-001. Icons (SEP-973) on tools, prompts, resources and servers: icon
  consumers "MUST reject icon URIs that use unsafe schemes and redirects, such as
  `javascript:`, `file:`, `ftp:`, `ws:`", and an SVG can carry script. An icon `src`
  whose scheme is neither `https` nor `data` (plain `http` to a remote host included),
  or an SVG data URI holding `<script>`, `<foreignObject>` or an event-handler
  attribute, is reported.

Definitions are read wherever AAK reads them: inline `tools` in every client's MCP
config (`_mcp_dialects`, the files tool_poisoning reads) and an MCP Registry
`server.json`'s or an MCPB manifest's `icons`; server cards, saved list responses,
saved `initialize`/`server/discover` answers and `live-v1` snapshots; Python and
TS/JS literals (`_mcp_definitions`); and, under `aak scan --live`, what a server
listed (`check_definitions`, `check_server_info`). Each schema is walked once, by an
explicit stack over its subschemas, so a schema nested far past `MAX_DEPTH` costs its
size; a subschema reached twice (a YAML alias) is walked once.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding

from ._helpers import is_loopback_url, loads_json, make_finding, parse_python, placed, shown_path
from ._mcp_definitions import (
    SCHEMA_KEYS,
    SourceDefinition,
    definition_files,
    js_definitions,
    json_servers,
    python_definitions,
)
from ._mcp_dialects import load

REF_RULE = "AAK-MCP-SCHEMA-001"
HEADER_RULE = "AAK-MCP-SCHEMA-002"
BOUNDS_RULE = "AAK-MCP-SCHEMA-003"
HEADER_NAME_RULE = "AAK-MCP-SCHEMA-004"
HEADER_PLACEMENT_RULE = "AAK-MCP-SCHEMA-005"
ICON_RULE = "AAK-MCP-ICON-001"

#: AAK's bounds for AAK-MCP-SCHEMA-003; the specification names no number.
MAX_DEPTH = 32
MAX_SUBSCHEMAS = 1_000

#: How many steps of a subschema's location the evidence shows.
_PATH_STEPS = 6
#: How much of an icon `src` or a `$ref` the evidence quotes.
_SHOWN = 120

_NEEDLES = ("inputSchema", "outputSchema", "input_schema", "output_schema", "icons", "x-mcp-header")

# The applicators of JSON Schema 2020-12 (and draft-07's `definitions`,
# `additionalItems` and array `items`), by the shape of what they hold.
_ONE_SUBSCHEMA = (
    "items", "additionalProperties", "unevaluatedProperties", "unevaluatedItems", "contains", "propertyNames",
    "not", "if", "then", "else", "additionalItems", "contentSchema",
)
_SUBSCHEMA_LISTS = ("allOf", "anyOf", "oneOf", "prefixItems", "items")
_SUBSCHEMA_MAPS = ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas")
_COMPOSITION = frozenset({"anyOf", "oneOf", "allOf", "if", "then", "else", "$defs"})
_COMPOSITION_NAMES = "anyOf, oneOf, allOf, if, then, else and $defs"

_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):")
_C0_AND_SPACE = "".join(chr(i) for i in range(0x21))
_SVG_HANDLER_RE = re.compile(r"[\s/\"']on[a-z]{3,}\s*=")

# ---- AAK-MCP-SCHEMA-002: what a parameter says it holds -------------------------
_SECRET_WORDS = frozenset({
    "password", "passwd", "passphrase", "secret", "apikey", "token", "credential", "credentials",
    "privatekey", "authorization",
})
_PERSONAL_WORDS = frozenset({"email", "phone", "ssn"})
#: A token a client pages with is not a secret (`page_token`, `nextToken`).
_PAGING_WORDS = frozenset({"page", "pagination", "continuation", "next", "cursor", "sync", "resume"})
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_SECRET_TEXT_RE = re.compile(
    r"\b(?:password|passphrase|secret|api[ _-]?key|(?:access|refresh|bearer|auth) token|credentials?|"
    r"private[ _-]key)\b"
    r"|(?<!page )(?<!pagination )(?<!continuation )(?<!next )(?<!cursor )(?<!sync )\btoken\b",
    re.IGNORECASE,
)
_PERSONAL_TEXT_RE = re.compile(
    r"\b(?:e-?mail(?: address)?|phone(?: number)?|social security number|ssn)\b", re.IGNORECASE,
)

# ---- AAK-MCP-SCHEMA-004 / -005: an `x-mcp-header` a client must reject ---------
#: RFC 9110 Section 5.6.2 `tchar`.
_TCHAR_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
#: The types `x-mcp-header` may sit on are string, integer and boolean.
_NOT_PRIMITIVE = frozenset({"number", "object", "array", "null"})
_NOT_PRIMITIVE_IN_LIST = frozenset({"number", "object", "array"})
_INPUT_KEYS = frozenset({"inputSchema", "input_schema"})


def header_name_problem(value: Any) -> str | None:
    """Why an `x-mcp-header` value cannot be a header name (AAK-MCP-SCHEMA-004), or None."""
    if not isinstance(value, str):
        return f"is {type(value).__name__} {_shown(repr(value))}, not a string"
    if not value:
        return "is empty"
    if _CONTROL_RE.search(value):
        which = "a carriage return or line feed" if ("\r" in value or "\n" in value) else "a control character"
        return f"{_shown(repr(value))} holds {which}"
    if not _TCHAR_RE.fullmatch(value):
        return f"{_shown(repr(value))} holds a character an HTTP header name may not (RFC 9110 `tchar`)"
    return None


def _type_problem(subschema: dict[str, Any]) -> str | None:
    declared = subschema.get("type")
    if isinstance(declared, str) and declared in _NOT_PRIMITIVE:
        return f"a parameter of type `{declared}`"
    if isinstance(declared, list):
        bad = sorted({t for t in declared if isinstance(t, str) and t in _NOT_PRIMITIVE_IN_LIST})
        if bad:
            return f"a parameter whose types include `{'`, `'.join(bad)}`"
    return None


@dataclass(frozen=True)
class Problem:
    """One thing a definition is reported for: the rule, the evidence after the
    subject, the object it sits in (for its line in source), and the text its line
    is found by in a JSON file."""

    rule_id: str
    message: str
    node: Any
    key: str


def _shown(value: str) -> str:
    return value if len(value) <= _SHOWN else value[:_SHOWN] + "..."


def _scheme(value: str) -> tuple[str, str]:
    """A URI's scheme in lower case ("" when it has none) and the URI as a client
    reads it: C0 controls and spaces stripped from both ends, tabs and newlines
    removed (the WHATWG URL parser's first steps)."""
    cleaned = value.strip(_C0_AND_SPACE).replace("\t", "").replace("\n", "").replace("\r", "")
    m = _SCHEME_RE.match(cleaned)
    return (m.group(1).lower() if m else ""), cleaned


def _network_ref(ref: str, base: str) -> str | None:
    """Why `ref` resolves to a network URI, or None."""
    scheme, cleaned = _scheme(ref)
    if scheme in ("http", "https"):
        return f"points at {_shown(cleaned)!r}"
    if not scheme and cleaned.startswith("//"):
        return f"is the network-path reference {_shown(cleaned)!r}"
    if not scheme and base and cleaned and not cleaned.startswith("#"):
        return f"is {_shown(cleaned)!r}, resolved against the network `$id` {_shown(base)!r}"
    return None


def _words(name: str) -> list[str]:
    return [w.lower() for w in _WORD_RE.findall(name)]


def _name_holds(name: str) -> str | None:
    """`a secret` or `personal data` when a parameter or header name says so."""
    words = _words(name)
    joined = {a + b for a, b in zip(words, words[1:])}
    for i, word in enumerate(words):
        if word == "token" and i and words[i - 1] in _PAGING_WORDS:
            continue
        if word in _SECRET_WORDS:
            return "a secret"
        if word in _PERSONAL_WORDS:
            return "personal data"
    if joined & {"apikey", "privatekey", "accesskey", "secretkey"}:
        return "a secret"
    if joined & {"phonenumber", "emailaddress"}:
        return "personal data"
    return None


def _header_problem(name: str, subschema: dict[str, Any]) -> str | None:
    header = subschema.get("x-mcp-header")
    header_name = header if isinstance(header, str) and header else name
    description = subschema.get("description")
    said: dict[str, list[str]] = {}
    for where, what in (
        ("name", _name_holds(name)),
        ("header name", _name_holds(header_name) if header_name != name else None),
        ("description", None if not isinstance(description, str) else
         ("a secret" if _SECRET_TEXT_RE.search(description) else
          "personal data" if _PERSONAL_TEXT_RE.search(description) else None)),
    ):
        if what:
            said.setdefault(what, []).append(where)
    if not said:
        return None
    reasons = " and ".join(
        f"its {' and '.join(wheres)} {'say' if len(wheres) > 1 else 'says'} it holds {what}"
        for what, wheres in said.items()
    )
    return (f"parameter {name!r} is sent in the `Mcp-Param-{_shown(header_name)}` header (`x-mcp-header`), "
            f"and {reasons}")


def _location(nodes: list[tuple[int, str]], index: int) -> str:
    steps: list[str] = []
    while index > 0 and len(steps) <= _PATH_STEPS:
        parent, step = nodes[index]
        steps.append(step)
        index = parent
    steps.reverse()
    if len(steps) > _PATH_STEPS:
        return ".../" + "/".join(steps[1:])
    return "/" + "/".join(steps) if steps else "the root"


def schema_problems(key: str, schema: Any) -> list[Problem]:
    """AAK-MCP-SCHEMA-001 to -005 on one tool schema, in document order. `key` names
    the schema in the evidence (`inputSchema`); -004 and -005 read an input schema only."""
    if not isinstance(schema, dict):
        return []
    problems: list[Problem] = []
    nodes: list[tuple[int, str]] = [(-1, "")]
    # Each entry: the subschema, its place in `nodes`, its depth, the network base
    # its `$ref`s resolve against, and whether `properties` keys alone lead to it.
    stack: list[tuple[dict[str, Any], int, int, str, bool]] = [(schema, 0, 0, "", True)]
    seen = {id(schema)}
    headers: dict[str, tuple[int, str]] = {}
    input_schema = key in _INPUT_KEYS
    deepest = 0
    composed = 0
    while stack:
        node, index, depth, base, static = stack.pop()
        if input_schema and "x-mcp-header" in node:
            problems.extend(_header_rules(key, node, nodes, index, static, headers))
        deepest = max(deepest, depth)
        ident = node.get("$id")
        if isinstance(ident, str) and _scheme(ident)[0] in ("http", "https"):
            base = ident
        for keyword in ("$ref", "$dynamicRef"):
            ref = node.get(keyword)
            if isinstance(ref, str):
                why = _network_ref(ref, base)
                if why:
                    problems.append(Problem(
                        REF_RULE, f"{key} `{keyword}` at {_location(nodes, index)} {why}, a network URI a client "
                        "would fetch", node, ref.strip()[:80] or keyword))
        props = node.get("properties")
        if isinstance(props, dict):
            for name, sub in props.items():
                if isinstance(sub, dict) and "x-mcp-header" in sub:
                    message = _header_problem(str(name), sub)
                    if message:
                        problems.append(Problem(HEADER_RULE, f"{key} {message}", sub, str(name)))
        children: list[tuple[str, dict[str, Any], bool]] = []
        for keyword in _ONE_SUBSCHEMA:
            value = node.get(keyword)
            if isinstance(value, dict):
                children.append((keyword, value, keyword in _COMPOSITION))
        for keyword in _SUBSCHEMA_LISTS:
            value = node.get(keyword)
            if isinstance(value, list):
                children.extend((f"{keyword}[{i}]", item, keyword in _COMPOSITION)
                                for i, item in enumerate(value) if isinstance(item, dict))
        for keyword in _SUBSCHEMA_MAPS:
            value = node.get(keyword)
            if isinstance(value, dict):
                children.extend((f"{keyword}/{name}", item, keyword in _COMPOSITION)
                                for name, item in value.items() if isinstance(item, dict))
        for step, child, composition in reversed(children):
            if id(child) in seen:
                continue
            seen.add(id(child))
            composed += composition
            nodes.append((index, step))
            stack.append((child, len(nodes) - 1, depth + 1, base, static and step.startswith("properties/")))
    over: list[str] = []
    if deepest > MAX_DEPTH:
        over.append(f"nests subschemas {deepest} levels deep (AAK's bound: {MAX_DEPTH})")
    if composed > MAX_SUBSCHEMAS:
        over.append(f"holds {composed:,} subschemas under {_COMPOSITION_NAMES} (AAK's bound: {MAX_SUBSCHEMAS:,})")
    if over:
        problems.append(Problem(BOUNDS_RULE, f"{key} {' and '.join(over)}", schema, key))
    return problems


def _header_rules(key: str, node: dict[str, Any], nodes: list[tuple[int, str]], index: int, static: bool,
                  headers: dict[str, tuple[int, str]]) -> list[Problem]:
    """AAK-MCP-SCHEMA-004 and -005 on one subschema that carries `x-mcp-header`.
    `headers` maps each lower-cased name seen so far in this schema to its place,
    so a repeat is reported where it repeats."""
    value = node["x-mcp-header"]
    where = _location(nodes, index)
    step = nodes[index][1]
    line_key = step.rsplit("/", 1)[-1] if index else "x-mcp-header"
    found: list[Problem] = []
    bad_name = header_name_problem(value)
    if bad_name:
        found.append(Problem(HEADER_NAME_RULE, f"{key} `x-mcp-header` at {where} {bad_name}", node, line_key))
    misplaced: list[str] = []
    if index == 0:
        misplaced.append("sits on the schema root, not on a parameter")
    elif not static:
        misplaced.append("is reached through something other than `properties` keys (`items`, a composition "
                         "keyword, `$defs` or `patternProperties`)")
    typed = _type_problem(node)
    if typed:
        misplaced.append(f"is on {typed}; only `string`, `integer` and `boolean` are allowed")
    if isinstance(value, str) and value:
        first, first_where = headers.setdefault(value.lower(), (index, where))
        if first != index:
            misplaced.append(f"repeats the header name {_shown(repr(value))} already used at {first_where}, "
                             "compared without case")
    if misplaced:
        found.append(Problem(HEADER_PLACEMENT_RULE, f"{key} `x-mcp-header` at {where} {'; it '.join(misplaced)}",
                             node, line_key))
    return found


def _svg_problem(uri: str) -> str | None:
    head, comma, payload = uri[5:].partition(",")
    media = head.lower()
    if not comma or "svg" not in media:
        return None
    if media.endswith(";base64"):
        squeezed = "".join(payload.split())
        try:
            text = base64.b64decode(squeezed + "=" * (-len(squeezed) % 4)).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            return None
    else:
        text = unquote(payload)
    lowered = text.lower()
    if "<script" in lowered:
        return "an SVG data URI holding a <script> element"
    if "<foreignobject" in lowered:
        return "an SVG data URI holding a <foreignObject> element"
    if _SVG_HANDLER_RE.search(lowered):
        return "an SVG data URI with an event-handler attribute"
    return None


def icon_problem(src: str) -> str | None:
    """Why an icon `src` is one a consumer must reject, or None."""
    scheme, cleaned = _scheme(src)
    if not scheme or scheme == "https":
        return None
    if scheme == "data":
        return _svg_problem(cleaned)
    if scheme == "http":
        return None if is_loopback_url(cleaned) else "plain http to a remote host"
    if len(scheme) == 1:
        return "a local file path"
    return f"the `{scheme}:` scheme"


def icon_problems(icons: Any) -> list[Problem]:
    """AAK-MCP-ICON-001 on one `icons` list."""
    problems: list[Problem] = []
    for icon in icons if isinstance(icons, list) else ():
        if not isinstance(icon, dict) or not isinstance(icon.get("src"), str):
            continue
        src = icon["src"]
        why = icon_problem(src)
        if why:
            problems.append(Problem(ICON_RULE, f"icon src {_shown(src)!r} uses {why}", icon, src.strip()[:80]))
    return problems


def _item_name(item: dict[str, Any]) -> str:
    for key in ("name", "uri", "uriTemplate"):
        if isinstance(item.get(key), str):
            return str(item[key])
    return "<unnamed>"


def item_problems(kind: str, items: Any) -> list[tuple[str, Problem]]:
    """`(subject, problem)` for each tool, prompt or resource definition in a list:
    a tool's schemas and every item's icons."""
    found: list[tuple[str, Problem]] = []
    for item in items if isinstance(items, list) else ():
        if not isinstance(item, dict):
            continue
        subject = f"{kind} '{_item_name(item)}'"
        if kind == "tool":
            for key in SCHEMA_KEYS:
                found.extend((subject, p) for p in schema_problems(key, item.get(key)))
        found.extend((subject, p) for p in icon_problems(item.get("icons")))
    return found


def _definitions_of(tools: Any, prompts: Any = (), resources: Any = ()) -> list[tuple[str, Problem]]:
    return [*item_problems("tool", tools), *item_problems("prompt", prompts), *item_problems("resource", resources)]


def _finding(rel_path: str, lead: str, subject: str, problem: Problem, line: int | None = None) -> Finding:
    who = f"{lead}, {subject}" if lead and subject else (lead or subject)
    return make_finding(problem.rule_id, rel_path, f"{who}: {problem.message}" if who else problem.message, line)


def check_definitions(server_name: str, kind: str, items: Any, rel_path: str = "") -> list[Finding]:
    """AAK-MCP-SCHEMA-001 to -005 and AAK-MCP-ICON-001 on one server's list of tools,
    prompts or resources (`kind` is `tool`, `prompt` or `resource`), wherever it came
    from. Findings carry no line.

    Caller: `aak scan --live` (`live/findings.py`), on each list a server returned.
    """
    lead = f"Server '{server_name}'" if server_name else ""
    return [_finding(rel_path, lead, subject, p) for subject, p in item_problems(kind, items)]


def check_server_info(server_name: str, server_info: Any, rel_path: str = "") -> list[Finding]:
    """AAK-MCP-ICON-001 on the icons a server gives for itself (`serverInfo.icons`).

    Caller: `aak scan --live` (`live/findings.py`).
    """
    icons = server_info.get("icons") if isinstance(server_info, dict) else None
    lead = f"Server '{server_name}'" if server_name else "Server"
    return [_finding(rel_path, lead, "", p) for p in icon_problems(icons)]


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------


def _config_findings(project_root: Path, include_user_config: bool, surface_scope: str,
                     read: set[Path], scanned: set[str]) -> list[Finding]:
    """Inline tools in every client's MCP config, and a publisher manifest's icons."""
    findings: list[Finding] = []
    for config_path in surfaces.scoped_mcp_config_files(
        project_root, reach="any", include_user_config=include_user_config, surface_scope=surface_scope,
    ):
        config = load(config_path)
        if config is None:
            continue
        read.add(config_path)
        rel = shown_path(config_path, project_root)
        scanned.add(rel)
        unplaced: list[tuple[Finding, object, str | None]] = []
        for server_name, server, _map in config.servers():
            for subject, problem in item_problems("tool", server.get("tools")):
                unplaced.append((_finding(rel, f"Server '{server_name}'", subject, problem), problem.key, server_name))
        data = config.data
        if config.dialect in surfaces.PUBLISHER_DIALECTS and isinstance(data, dict):
            name = data.get("name")
            lead = f"Server '{name}'" if isinstance(name, str) and name else "Server"
            for problem in icon_problems(data.get("icons")):
                unplaced.append((_finding(rel, lead, "", problem), problem.key, None))
        findings.extend(sorted(config.place(unplaced), key=_order))
    return findings


def _order(finding: Finding) -> tuple[int, str, str]:
    return finding.line_number or 0, finding.rule_id, finding.evidence or ""


def _json_findings(rel: str, text: str, path: Path) -> list[Finding] | None:
    try:
        data = loads_json(text, path)
    except ValueError:
        return None
    servers = json_servers(rel, data)
    if not servers:
        return None
    unplaced: list[tuple[Finding, str]] = []
    for server in servers:
        lead = f"Server '{server.name}' ({server.source})" if server.name else f"Server ({server.source})"
        for subject, problem in _definitions_of(server.tools, server.prompts, server.resources):
            unplaced.append((_finding(rel, lead, subject, problem), problem.key))
        for problem in icon_problems(server.icons):
            unplaced.append((_finding(rel, lead, "", problem), problem.key))
    return sorted(placed(text, unplaced), key=_order)


def _source_findings(rel: str, text: str, path: Path, language: str) -> list[Finding] | None:
    lines: dict[int, int] = {}
    if language == "python":
        try:
            tree = parse_python(text, path)
        except (SyntaxError, ValueError):
            return None
        definitions = python_definitions(tree, lines)
    else:
        definitions = js_definitions(text, lines)
    if not definitions:
        return None
    found: list[Finding] = []
    for definition in definitions:
        problems: Iterable[Problem]
        if definition.kind == "schema":
            problems = schema_problems(definition.key, definition.value)
        elif definition.kind == "icons":
            problems = icon_problems(definition.value)
        elif definition.kind == "header":
            problems = _field_problems(definition)
        else:
            continue
        found.extend(_finding(rel, "", definition.subject, p, lines.get(id(p.node), definition.line))
                     for p in problems)
    return sorted(found, key=_order)


def _field_problems(definition: SourceDefinition) -> list[Problem]:
    """AAK-MCP-SCHEMA-002 and -004 on a Pydantic `Field(json_schema_extra={...})`: the
    field's name and `description=` are the parameter's. Its type and place in the
    schema are not known here, so -005 is not judged."""
    extra = definition.value
    if not isinstance(extra, dict) or "x-mcp-header" not in extra or not definition.key:
        return []
    subschema = dict(extra)
    if definition.description and not isinstance(subschema.get("description"), str):
        subschema["description"] = definition.description
    found: list[Problem] = []
    bad_name = header_name_problem(extra["x-mcp-header"])
    if bad_name:
        found.append(Problem(HEADER_NAME_RULE, f"`Field(json_schema_extra=...)` `x-mcp-header` of parameter "
                             f"{definition.key!r} {bad_name}", extra, definition.key))
    message = _header_problem(definition.key, subschema)
    if message:
        found.append(Problem(HEADER_RULE, f"`Field(json_schema_extra=...)` {message}", extra, definition.key))
    return found


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """Report MCP tool schemas that reference a network URI, mirror a secret into a
    header or pass AAK's bounds, and icons with an unsafe `src`.

    Args:
        project_root: The root directory of the project to scan.
        include_user_config: Also read every client's user MCP config the surface table lists.
        surface_scope: `machine` reads the user's and the machine-wide MCP configs alone.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    scanned: set[str] = set()
    read: set[Path] = set()
    findings = _config_findings(project_root, include_user_config, surface_scope, read, scanned)
    if not surfaces.scope_reach(include_user_config, surface_scope)[0]:
        return findings, scanned
    for path, rel, language, text in definition_files(project_root, _NEEDLES, frozenset(read)):
        found = (_json_findings(rel, text, path) if language == "json"
                 else _source_findings(rel, text, path, language))
        if found is None:
            continue
        scanned.add(rel)
        findings.extend(found)
    return findings, scanned


__all__ = [
    "BOUNDS_RULE",
    "HEADER_NAME_RULE",
    "HEADER_PLACEMENT_RULE",
    "HEADER_RULE",
    "ICON_RULE",
    "MAX_DEPTH",
    "MAX_SUBSCHEMAS",
    "REF_RULE",
    "check_definitions",
    "check_server_info",
    "header_name_problem",
    "icon_problem",
    "scan",
    "schema_problems",
]
