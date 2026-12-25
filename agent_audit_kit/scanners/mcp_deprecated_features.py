"""MCP 2026-07-28 deprecated-feature scanner — AAK-MCP-DEPRECATED-001..005.

The ratified MCP 2026-07-28 spec ships the protocol's first formal
deprecation policy (SEP-2596: a minimum 12-month window between deprecation and
removal) and, under it, annotation-deprecates three core features via SEP-2577:

  - ``roots``    (AAK-MCP-DEPRECATED-001) -> pass workspace paths as tool params.
  - ``sampling`` (AAK-MCP-DEPRECATED-002) -> call the LLM provider API directly.
  - ``logging``  (AAK-MCP-DEPRECATED-003) -> emit to stderr / OpenTelemetry.

They stay functional for at least a year (runway to ~mid-2027) but are on the
removal path. This scanner flags continued use of each deprecated surface —
across MCP config files, manifests, and server/client source — so authors can
migrate inside the window instead of breaking on removal.

Detection is deliberately tight to avoid firing on ordinary code (e.g. Python's
stdlib ``logging`` / ``logger.setLevel``): the MCP method strings
(``roots/list``, ``sampling/createMessage``, ``logging/setLevel``) and the SDK
type names are MCP-unique and fire on their own; the softer markers (SDK method
aliases, a ``capabilities`` object key) require an MCP context in the file.

Two INFO notices read source only, and only what the revision's deprecated-features
registry lists: the HTTP+SSE transport (AAK-MCP-DEPRECATED-004, SEP-2596; client
configs that name it are AAK-TRANSPORT-003's) and Dynamic Client Registration with no
Client ID Metadata Document anywhere in the project (AAK-MCP-DEPRECATED-005, PR #2858).
A report-only rule is INFO, so neither fails a build.

Source: https://modelcontextprotocol.io/specification/2026-07-28/changelog
        https://modelcontextprotocol.io/specification/2026-07-28/deprecated
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from agent_audit_kit.discovery import MCP_SERVER_CONFIGS
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    find_line_number,
    in_skip_dir,
    loads_json,
    loads_jsonc,
    make_finding,
    read_text_refusing,
    relative_posix,
)

_CAP_TO_RULE = {
    "roots": "AAK-MCP-DEPRECATED-001",
    "sampling": "AAK-MCP-DEPRECATED-002",
    "logging": "AAK-MCP-DEPRECATED-003",
}

_LANG_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".java", ".kt"}
# A tuple, not a set: the files are read in this order, and a set of strings
# iterates in an order that changes with each process's hash seed, so two runs
# of `aak scan` listed the same findings in different orders.
_CONFIG_NAMES = (
    *MCP_SERVER_CONFIGS,
    "package.json", "pyproject.toml",
)
_CONFIG_GLOBS = ("*.mcp.json", "*.mcp.yaml", "*.mcp.yml")
_MAX_FILE_BYTES = 1_000_000

# Any MCP signal in the file; gates the softer per-feature markers below.
_MCP_HINT = re.compile(
    r"modelcontextprotocol|FastMCP|McpServer|@mcp\.|mcp\.server|from\s+mcp\b"
    r"|import\s+mcp\b|ServerCapabilities|mcpServers|@modelcontextprotocol/",
    re.IGNORECASE,
)

# MCP-unique markers — these fire on their own (no hint required).
_STRONG = {
    "AAK-MCP-DEPRECATED-001": re.compile(
        r"\broots/list\b|notifications/roots/list_changed"
        r"|\bListRootsRequest\b|\bListRootsResult\b|\bsend_roots_list_changed\b"
        r"|\bsendRootsListChanged\b|\bRootsListChangedNotification\b"
    ),
    "AAK-MCP-DEPRECATED-002": re.compile(
        r"\bsampling/createMessage\b|\bCreateMessageRequest(?:Schema)?\b"
        r"|\bRequestSampling\b"
    ),
    "AAK-MCP-DEPRECATED-003": re.compile(
        r"\blogging/setLevel\b|\bLoggingMessageNotification\b"
        r"|\bSetLevelRequest(?:Schema)?\b|\bLoggingLevel\b"
    ),
}

# Softer markers — require an MCP hint in the same file. The block after
# `capabilities: {` or `ServerCapabilities(` stops at the next such opener as
# well as at its closer: with `[^}]*` alone, a file of openers and no closer read
# to the end once per opener. An opener inside another's block reads the rest
# itself, so a file matches exactly when it did; the match then starts there.
_CAPS_BLOCK = r"capabilities\s*[:=]\s*\{(?:(?!capabilities\s*[:=]\s*\{)[^}])*"
_CAPS_CALL = r"ServerCapabilities\s*\((?:(?!ServerCapabilities\s*\()[^)])*"
_WEAK = {
    "AAK-MCP-DEPRECATED-001": re.compile(
        r"\blist_roots\s*\(|\blistRoots\s*\(|" + _CAPS_BLOCK + r"\broots\b"
        r"|" + _CAPS_CALL + r"\broots\s*="
    ),
    "AAK-MCP-DEPRECATED-002": re.compile(
        r"\bcreate_message\s*\(|\.sampling\.create\s*\("
        r"|" + _CAPS_BLOCK + r"\bsampling\b"
        r"|" + _CAPS_CALL + r"\bsampling\s*="
    ),
    "AAK-MCP-DEPRECATED-003": re.compile(
        _CAPS_BLOCK + r"\blogging\b"
        r"|" + _CAPS_CALL + r"\blogging\s*="
    ),
}

# AAK-MCP-DEPRECATED-004: the HTTP+SSE transport set up in source. An import of
# the SDKs' SSE modules or a construction of their SSE classes fires alone; the
# softer calls need the MCP hint above in the same file. A class only named (in a
# comment, a docstring or a pattern) sets nothing up and is not read.
_SSE_STRONG = re.compile(
    r"\bfrom\s+mcp\.(?:server|client)\.sse\s+import\b"
    r"|\bimport\s+mcp\.(?:server|client)\.sse\b"
    r"|\bSseServerTransport\s*\("
    r"|\bnew\s+SSE(?:Server|Client)Transport\s*\("
    r"""|["']@modelcontextprotocol/sdk/(?:server|client)/sse(?:\.js)?["']"""
)
_SSE_WEAK = re.compile(
    r"""\btransport\s*=\s*["']sse["']\s*[,)]"""
    r"""|\btransportType\s*:\s*["']sse["']"""
    r"""|\.run\s*\(\s*["']sse["']"""
    r"""|\.sse_app\s*\(|\brun_sse_async\s*\(|\bsse_client\s*\("""
)

# AAK-MCP-DEPRECATED-005: registering through Dynamic Client Registration. An
# endpoint read is a subscript, `.get(...)` or attribute, never an assignment.
_DCR_CALL = re.compile(
    r"\bregisterClient\s*\(|\bOAuthClientProvider\s*\("
    r"""|\[\s*["']registration_endpoint["']\s*\](?!\s*=(?!=))"""
    r"""|\.get\(\s*["']registration_endpoint["']"""
    r"|\.registration_endpoint\b(?!\s*=(?!=))"
    r"|\bClientRegistrationOptions\s*\(\s*enabled\s*=\s*True\b"
)
# A TypeScript `OAuthClientProvider` that stores what registration returns.
_TS_PROVIDER = re.compile(r"\bOAuthClientProvider\b")
_SAVES_CLIENT = re.compile(r"\bsaveClientInformation\b")
# Any of these in any file read: the project offers a Client ID Metadata Document.
_CIMD = re.compile(
    r"\bclientMetadataUrl\b|\bclient_metadata_url\b"
    r"|\bclient_id_metadata_document_supported\b|\bclientIdMetadataDocumentSupported\b"
)

_SSE_RULE = "AAK-MCP-DEPRECATED-004"
_DCR_RULE = "AAK-MCP-DEPRECATED-005"

_EVIDENCE = {
    "AAK-MCP-DEPRECATED-001": "Deprecated MCP `roots` capability in use (SEP-2577) — migrate to tool params / config before removal.",
    "AAK-MCP-DEPRECATED-002": "Deprecated MCP `sampling` capability in use (SEP-2577) — call the LLM provider API directly before removal.",
    "AAK-MCP-DEPRECATED-003": "Deprecated MCP `logging` capability in use (SEP-2577) — use stderr / OpenTelemetry before removal.",
    _SSE_RULE: "HTTP+SSE transport set up in code (`{match}`); the 2026-07-28 registry lists it as Deprecated "
               "(SEP-2596): migrate to Streamable HTTP.",
    _DCR_RULE: "Dynamic Client Registration in use (`{match}`) and no file here offers a Client ID Metadata "
               "Document; the 2026-07-28 registry lists registration as Deprecated (PR #2858).",
}


def _line_of(text: str, start: int) -> int:
    return text.count("\n", 0, start) + 1


def _walk_capabilities(obj: object, found: set[str]) -> None:
    """Collect deprecated capability keys declared under any `capabilities`
    object anywhere in a parsed JSON structure (handles dict or list form).
    Iterative: `json.loads` accepts nesting deeper than Python's recursion
    limit, and the recursive walk this was took the scanner down on one such
    file."""
    stack: list[object] = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "capabilities":
                    if isinstance(value, dict):
                        found.update(c for c in value if c in _CAP_TO_RULE)
                    elif isinstance(value, list):
                        found.update(c for c in value if isinstance(c, str) and c in _CAP_TO_RULE)
                stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)


def _json_capability_hits(text: str, jsonc: bool = False, path: Path | None = None) -> set[str]:
    """Rule IDs for deprecated capabilities declared in a JSON `capabilities`
    block (precise; multi-key safe). Empty when the file is not JSON.

    With `jsonc`, an MCP config is read as VS Code reads `.vscode/mcp.json`, so
    a comment or a trailing comma no longer hides its `capabilities` block.
    Source files and `package.json` stay strict JSON.
    """
    try:
        data = loads_jsonc(text, path) if jsonc else loads_json(text, path)
    except (json.JSONDecodeError, ValueError):
        return set()
    found: set[str] = set()
    _walk_capabilities(data, found)
    return {_CAP_TO_RULE[c] for c in found}


def _check_text(text: str, has_hint: bool, jsonc: bool = False, path: Path | None = None) -> dict[str, int]:
    """Return {rule_id: line} for each deprecated feature matched in text.

    Merges regex markers (source-side) with a JSON `capabilities` walk
    (config-side, multi-key safe). One entry per feature.
    """
    out: dict[str, int] = {}
    for rule_id, strong in _STRONG.items():
        m = strong.search(text)
        if m is None and has_hint:
            m = _WEAK[rule_id].search(text)
        if m is not None:
            out[rule_id] = _line_of(text, m.start())

    for rule_id in sorted(_json_capability_hits(text, jsonc, path)):
        if rule_id not in out:
            cap = next(c for c, r in _CAP_TO_RULE.items() if r == rule_id)
            out[rule_id] = find_line_number(text, f'"{cap}"') or 1
    return out


def _source_notices(text: str, has_hint: bool) -> dict[str, tuple[int, str]]:
    """{rule_id: (line, matched text)} for AAK-MCP-DEPRECATED-004 and -005 in one
    source file. -005 is kept by `scan` only when no file offers a metadata document."""
    out: dict[str, tuple[int, str]] = {}
    sse = _SSE_STRONG.search(text) or (_SSE_WEAK.search(text) if has_hint else None)
    if sse is not None:
        out[_SSE_RULE] = (_line_of(text, sse.start()), sse.group(0))
    if has_hint:
        dcr = _DCR_CALL.search(text)
        if dcr is None and _SAVES_CLIENT.search(text) and _TS_PROVIDER.search(text):
            dcr = _SAVES_CLIENT.search(text)
        if dcr is not None:
            out[_DCR_RULE] = (_line_of(text, dcr.start()), dcr.group(0))
    return out


def _candidate_files(project_root: Path) -> list[Path]:
    out: list[Path] = []
    seen: set[Path] = set()
    for name in _CONFIG_NAMES:
        p = project_root / name
        if p.is_file() and p not in seen:
            out.append(p)
            seen.add(p)
    for pattern in _CONFIG_GLOBS:
        for p in project_root.rglob(pattern):
            if p.is_file() and p not in seen and not in_skip_dir(p, project_root):
                out.append(p)
                seen.add(p)
    for p in project_root.rglob("*"):
        if p.suffix in _LANG_EXTS and p.is_file() and p not in seen:
            if in_skip_dir(p, project_root):
                continue
            out.append(p)
            seen.add(p)
    return out


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan for MCP 2026-07-28 deprecated features: roots, sampling and logging,
    the HTTP+SSE transport and Dynamic Client Registration.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    registrations: list[Finding] = []
    offers_cimd = False
    scanned: set[str] = set()

    for path in _candidate_files(project_root):
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = read_text_refusing(path, _MAX_FILE_BYTES, errors="replace")
        except OSError:
            continue
        rel = relative_posix(path, project_root)
        scanned.add(rel)
        has_hint = bool(_MCP_HINT.search(text))
        jsonc = path.suffix == ".json" and path.name != "package.json"
        for rule_id, line in _check_text(text, has_hint, jsonc, path).items():
            findings.append(make_finding(rule_id, rel, _EVIDENCE[rule_id], line))
        offers_cimd = offers_cimd or _CIMD.search(text) is not None
        if path.suffix in _LANG_EXTS:
            for rule_id, (line, match) in _source_notices(text, has_hint).items():
                finding = make_finding(rule_id, rel, _EVIDENCE[rule_id].format(match=match.strip()), line)
                (registrations if rule_id == _DCR_RULE else findings).append(finding)

    if not offers_cimd:
        findings.extend(registrations)
    return findings, scanned
