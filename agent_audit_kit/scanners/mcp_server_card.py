"""Static audit of remote MCP Server Cards — SEP-1649 (`/.well-known/mcp/server-card.json`).

SEP-1649 (superseded-in-draft by SEP-2127; MCP spec discovery track) has servers
publish a **server card** at ``/.well-known/mcp/server-card.json`` — a JSON
document with ``serverInfo``, ``transport`` (``type`` + ``endpoint``),
``capabilities``, ``authentication`` (``required`` + ``schemes``), and a summary
of ``tools`` (each with a ``description``). A client fetches the card *before*
connecting and trusts what it declares, so the card itself is an attack surface.

This scanner statically audits a server card (from a committed file, or the one
card ``AAK_FETCH_SERVER_CARD_URL`` points at) and emits four deterministic rules:

- **AAK-MCP-CARD-001** — tool-description poisoning / imperative-injection in a
  ``tools[].description``. Reuses the ``tool_poisoning`` detectors (invisible
  Unicode, prompt-injection, cross-tool reference, encoded payloads) — the same
  regexes AAK-POISON-001..006 use; nothing duplicated.
- **AAK-MCP-CARD-002** — declared-transport vs advertised-capability mismatch
  (e.g. a network transport that declares ``authentication.required: false``, or
  a ``stdio`` transport advertising a remote ``endpoint`` URL).
- **AAK-MCP-CARD-003** — missing / invalid signature or provenance (no
  ``signature`` / ``provenance`` / ``attestation`` / ``publisher`` field, or one
  present but empty/placeholder). An unsigned card's self-declared tool list is
  trusted with no origin proof.
- **AAK-MCP-CARD-004** — over-broad capability claims (wildcard tool/scope
  claims, ``capabilities`` asserting everything, or ``authentication.required``
  true with an empty ``schemes`` list).

stdlib-only. Fetching is **opt-in and offline-by-default** per the zero-cloud
guardrail: only the ``AAK_FETCH_SERVER_CARD_URL`` environment variable makes
``scan`` fetch one card, from that URL; without it the scan makes zero network
calls.
"""

from __future__ import annotations

import json
import os
import urllib.request
from collections.abc import Iterator
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners._helpers import (
    find_line_number,
    in_skip_dir,
    loads_json,
    make_finding,
    placed,
    read_text_capped,
    relative_posix,
    url_readings,
)

# The card shape is shared with mcp_tool_schema and tool_poisoning (AAK-MCP-SCHEMA-*,
# AAK-MCP-ICON-001 and AAK-POISON-007 read a card's tools, icons and instructions;
# AAK-POISON-008 reads a card's instructions, not its tools).
from agent_audit_kit.scanners._mcp_definitions import CARD_NAME_RE as _CARD_NAME_RE
from agent_audit_kit.scanners._mcp_definitions import looks_like_card as _looks_like_card

# Reuse the tool-poisoning detectors — do NOT duplicate the regexes.
from agent_audit_kit.scanners.tool_poisoning import (
    _BASE64_RE,
    _CROSS_TOOL_RE,
    _HEX_SEQUENCE_RE,
    _PROMPT_INJECTION_RE,
    _has_invisible_unicode,
)

#: Whether `scan` may fetch the card `AAK_FETCH_SERVER_CARD_URL` names. `aak
#: check-file` (`fastpath`) judges one file and keeps only its findings, so it sets
#: this False for the length of a check and the check stays offline.
FETCH_ALLOWED: ContextVar[bool] = ContextVar("aak_server_card_fetch_allowed", default=True)

_CARD_POISON = "AAK-MCP-CARD-001"
_CARD_MISMATCH = "AAK-MCP-CARD-002"
_CARD_UNSIGNED = "AAK-MCP-CARD-003"
_CARD_BROAD = "AAK-MCP-CARD-004"

# A file is a server card if it is named like one (`_CARD_NAME_RE`), or its JSON
# carries the SEP-1649 shape (`_looks_like_card`: serverInfo, or tools beside
# capabilities, transport, protocolVersion or authentication).
_STDIO_TRANSPORTS = {"stdio", "local"}
_REMOTE_TRANSPORTS = {"http", "https", "sse", "streamable-http", "streamable_http", "ws", "wss"}


def _is_remote_endpoint(endpoint: str) -> bool:
    """True when a card's advertised endpoint is a network URL.

    A case-sensitive prefix test alone missed `HTTPS://mcp.example/` and
    ` https://mcp.example/`, both of which a client's `new URL()` opens over the
    network, so a card advertising one with `authentication.required: false`
    and no transport `type` passed. `url_readings` reads them; the prefix test
    still answers first.
    """
    return endpoint.startswith(("http://", "https://", "ws")) or bool(url_readings(endpoint))
_PROVENANCE_FIELDS = ("signature", "signatures", "provenance", "attestation",
                      "publisher", "publisherId", "publisher_id", "verified")
_PLACEHOLDER = {"", "todo", "changeme", "none", "null", "unsigned", "n/a",
                "placeholder", "xxx", "example"}
_WILDCARD_SCOPES = {"*", "all", "any", "full", "admin", "root", "*:*"}

_JSON_SUFFIXES = (".json",)


def _get(data: dict, *keys: str) -> Any:
    for k in keys:
        if k in data:
            return data[k]
    return None


def _audit_card(data: dict, rel_path: str, raw_text: str) -> list[Finding]:
    findings: list[Finding] = []

    # ---- (a) AAK-MCP-CARD-001: tool-description poisoning (reused detectors)
    tools = data.get("tools")
    if isinstance(tools, list):
        unplaced: list[tuple[Finding, str]] = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name", "?"))
            desc = tool.get("description")
            if not isinstance(desc, str):
                continue
            reasons: list[str] = []
            if _has_invisible_unicode(desc):
                reasons.append("invisible-unicode")
            if _PROMPT_INJECTION_RE.search(desc):
                reasons.append("prompt-injection")
            if _CROSS_TOOL_RE.search(desc):
                reasons.append("cross-tool-reference")
            if _BASE64_RE.search(desc) or _HEX_SEQUENCE_RE.search(desc):
                reasons.append("encoded-payload")
            if reasons:
                unplaced.append((make_finding(
                    _CARD_POISON,
                    rel_path,
                    (
                        f"Server-card tool '{name}' description is poisoned "
                        f"({', '.join(reasons)}) — a client that trusts the card "
                        f"ingests the injected instructions before connecting."
                    ),
                ), name))
        # Every poisoned tool's line in one pass over the file, not one search of it per tool.
        findings.extend(placed(raw_text, unplaced))

    # ---- (b) AAK-MCP-CARD-002: transport vs capability/auth mismatch
    transport = data.get("transport")
    ttype = ""
    endpoint = ""
    if isinstance(transport, dict):
        ttype = str(transport.get("type", "")).lower()
        endpoint = str(transport.get("endpoint", "") or transport.get("url", ""))
    elif isinstance(transport, str):
        ttype = transport.lower()
    auth = data.get("authentication")
    auth_required = auth.get("required") if isinstance(auth, dict) else None
    is_remote = ttype in _REMOTE_TRANSPORTS or _is_remote_endpoint(endpoint)
    if is_remote and auth_required is False:
        findings.append(make_finding(
            _CARD_MISMATCH,
            rel_path,
            (
                f"Server card advertises a remote transport ('{ttype or endpoint}') "
                f"but declares `authentication.required: false` — an "
                f"anyone-can-connect network endpoint."
            ),
            find_line_number(raw_text, "authentication") or find_line_number(raw_text, "transport"),
        ))
    if ttype in _STDIO_TRANSPORTS and _is_remote_endpoint(endpoint):
        findings.append(make_finding(
            _CARD_MISMATCH,
            rel_path,
            (
                f"Server card declares a `stdio`/local transport but advertises a "
                f"remote endpoint '{endpoint}' — declared transport and advertised "
                f"capability disagree."
            ),
            find_line_number(raw_text, "endpoint"),
        ))

    # ---- (c) AAK-MCP-CARD-003: missing / invalid signature or provenance
    prov_val = _get(data, *_PROVENANCE_FIELDS)
    prov_present = any(k in data for k in _PROVENANCE_FIELDS)
    prov_empty = prov_present and (
        prov_val in (None, [], {}, False)
        or (isinstance(prov_val, str) and prov_val.strip().lower() in _PLACEHOLDER)
    )
    if not prov_present or prov_empty:
        why = "no signature/provenance field" if not prov_present else "empty/placeholder signature"
        findings.append(make_finding(
            _CARD_UNSIGNED,
            rel_path,
            (
                f"Server card has {why} — its self-declared tool list and "
                f"endpoint are trusted with no origin proof (SEP-1649 cards are "
                f"fetched and trusted before connecting)."
            ),
            find_line_number(raw_text, "serverInfo") or 1,
        ))

    # ---- (d) AAK-MCP-CARD-004: over-broad capability claims
    caps = data.get("capabilities")
    broad_reason = ""
    if isinstance(caps, dict):
        # every capability enabled with no constraint object
        enabled = [k for k, v in caps.items() if v is True]
        if len(enabled) >= 3:
            broad_reason = f"all capabilities asserted ({', '.join(sorted(enabled)[:4])}...)"
    scopes = None
    if isinstance(auth, dict):
        scopes = auth.get("scopes") or auth.get("scope")
    scope_list = scopes if isinstance(scopes, list) else ([scopes] if scopes else [])
    if any(isinstance(s, str) and s.strip().lower() in _WILDCARD_SCOPES for s in scope_list):
        broad_reason = "wildcard auth scope (`*`/`all`)"
    if isinstance(auth, dict) and auth.get("required") is True:
        schemes = auth.get("schemes")
        if isinstance(schemes, list) and not schemes:
            broad_reason = "authentication.required is true but `schemes` is empty (no enforceable method)"
    if broad_reason:
        findings.append(make_finding(
            _CARD_BROAD,
            rel_path,
            (
                f"Server card makes over-broad capability/auth claims: "
                f"{broad_reason}. Scope the card to what the server actually "
                f"exposes."
            ),
            find_line_number(raw_text, "capabilities") or find_line_number(raw_text, "authentication"),
        ))

    return findings


# ---------------------------------------------------------------------------
# Optional opt-in fetch (offline by default)
# ---------------------------------------------------------------------------


def fetch_card(base_url: str, timeout: int = 15) -> dict | None:
    """Fetch a server card from ``<base_url>/.well-known/mcp/server-card.json``.

    Network op. ``scan`` calls it once, with the value of the
    ``AAK_FETCH_SERVER_CARD_URL`` environment variable, and only when that
    variable is set; no flag or config key turns it on, so every command that
    runs the scanners fetches exactly when the variable is set and never
    otherwise.
    """
    url = base_url.rstrip("/") + "/.well-known/mcp/server-card.json"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (opt-in)
            data = loads_json(resp.read().decode("utf-8", errors="ignore"), url)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def committed_cards(project_root: Path) -> Iterator[tuple[str, str, Any]]:
    """`(relative path, text, parsed JSON)` for each committed server card: a JSON
    file of at most 1 MB, outside `SKIP_DIRS`, named like a card, or shaped like one
    (`_looks_like_card`). The org-policy host rules read the same cards."""
    for path in project_root.rglob("*"):
        if path.suffix not in _JSON_SUFFIXES:
            continue
        if in_skip_dir(path, project_root):
            continue
        if not path.is_file():
            continue
        rel = relative_posix(path, project_root)
        try:
            if path.stat().st_size > 1_000_000:
                continue
            raw = read_text_capped(path, 1_000_000, errors="ignore")
        except OSError:
            continue

        # Only parse JSON that is named like a card or clearly shaped like one.
        named = bool(_CARD_NAME_RE.search(rel.replace("\\", "/")))
        if not named and "serverInfo" not in raw and '"tools"' not in raw:
            continue
        try:
            data = loads_json(raw, path)
        except ValueError:
            continue
        if not (named and isinstance(data, dict)) and not _looks_like_card(data):
            continue
        yield rel, raw, data


def card_endpoint(data: object) -> str:
    """The endpoint a card's `transport` advertises (`endpoint`, else `url`), or ""."""
    transport = data.get("transport") if isinstance(data, dict) else None
    if not isinstance(transport, dict):
        return ""
    return str(transport.get("endpoint", "") or transport.get("url", ""))


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan committed MCP server-card JSON files (offline).

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned_files: set[str] = set()

    for rel, raw, data in committed_cards(project_root):
        card_findings = _audit_card(data, rel, raw)
        if card_findings:
            scanned_files.add(rel)
            findings.extend(card_findings)

    # Optional opt-in fetch of a single explicitly-configured card URL.
    fetch_url = os.environ.get("AAK_FETCH_SERVER_CARD_URL")
    if fetch_url and FETCH_ALLOWED.get():
        data = fetch_card(fetch_url)
        if isinstance(data, dict):
            rel = f"<fetched:{fetch_url}>"
            scanned_files.add(rel)
            findings.extend(_audit_card(data, rel, json.dumps(data, indent=2)))

    return findings, scanned_files
