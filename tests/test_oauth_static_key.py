"""AAK-OAUTH-011: a fixed credential header on an MCP server its config sets up OAuth for.

Claude Code's `.mcp.json` takes an `oauth` object (`clientId`, `callbackPort`) on an
http server; Gemini CLI takes an `oauth` block with `enabled` and an
`authProviderType`. A credential header beside either sends a key that never expires
with every request to a server that takes OAuth tokens.
"""
from __future__ import annotations

import json
from pathlib import Path

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.scanners import mcp_config

RULE = "AAK-OAUTH-011"
URL = "https://mcp.example.invalid/mcp"
# The same URL as another entry might write it. It and HTTP are constants so this file
# never holds the remote-server shapes AAK-OAUTH-008 reads a config by.
SHOUTED_URL = "HTTPS://MCP.Example.Invalid/mcp/"
HTTP = "http"
# A literal key, built from pieces so the repository's own scan never reads one.
LITERAL = "Bearer " + "sk-live-" + "q7Zp" * 8


def _write(root: Path, rel: str, data: object) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _hits(root: Path) -> list:
    findings, _files = mcp_config.scan(root)
    return [f for f in findings if f.rule_id == RULE]


def _server(**fields: object) -> dict[str, object]:
    return {"type": HTTP, "url": URL, **fields}


def test_claude_code_oauth_beside_an_authorization_header(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", {"mcpServers": {"docs": _server(
        oauth={"clientId": "docs-client", "callbackPort": 8765},
        headers={"Authorization": "Bearer ${DOCS_TOKEN}"})}})
    [hit] = _hits(tmp_path)
    assert hit.severity is Severity.MEDIUM
    assert hit.category is Category.MCP_CONFIG
    assert hit.file_path == ".mcp.json"
    raw = (tmp_path / ".mcp.json").read_text().splitlines()
    assert '"Authorization"' in raw[hit.line_number - 1]
    assert hit.evidence == (
        "Server 'docs' sends a fixed value in the `Authorization` header, and the same entry sets up OAuth"
    )


def test_a_literal_key_never_reaches_the_evidence(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", {"mcpServers": {"docs": _server(
        oauth={"clientId": "docs-client"}, headers={"Authorization": LITERAL})}})
    [hit] = _hits(tmp_path)
    assert "q7Zp" not in hit.evidence
    assert redact_evidence(hit.evidence) == hit.evidence, "the redactor leaves the evidence as written"


def test_gemini_cli_auth_provider_type(tmp_path: Path) -> None:
    _write(tmp_path, ".gemini/settings.json", {"mcpServers": {"docs": {
        "httpUrl": URL, "authProviderType": "dynamic_discovery", "headers": {"X-Docs-Key": "${DOCS_KEY}"}}}})
    [hit] = _hits(tmp_path)
    assert hit.file_path == ".gemini/settings.json"
    assert "`X-Docs-Key`" in hit.evidence


def test_gemini_cli_oauth_enabled(tmp_path: Path) -> None:
    _write(tmp_path, ".gemini/settings.json", {"mcpServers": {"docs": {
        "httpUrl": URL, "oauth": {"enabled": True, "clientId": "c"}, "headers": {"Authorization": LITERAL}}}})
    assert len(_hits(tmp_path)) == 1


def test_vscode_servers_map(tmp_path: Path) -> None:
    _write(tmp_path, ".vscode/mcp.json", {"servers": {"docs": _server(
        oauth={"clientId": "c"}, headers={"X-API-Key": "${K}"})}})
    assert [h.file_path for h in _hits(tmp_path)] == [".vscode/mcp.json"]


def test_another_entry_at_the_same_url_shows_the_oauth_setup(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", {"mcpServers": {
        "docs-oauth": _server(oauth={"clientId": "c"}),
        "docs-key": {"type": HTTP, "url": SHOUTED_URL, "headers": {"X-Docs-Token": "${T}"}},
    }})
    [hit] = _hits(tmp_path)
    assert hit.evidence == (
        "Server 'docs-key' sends a fixed value in the `X-Docs-Token` header, "
        "and server 'docs-oauth' at the same URL sets up OAuth"
    )


def test_many_headers_are_counted_not_listed(tmp_path: Path) -> None:
    headers = {"Authorization": "${A}", "X-API-Key": "${B}", "X-Docs-Token": "${C}"}
    _write(tmp_path, ".mcp.json", {"mcpServers": {"docs": _server(oauth={"clientId": "c"}, headers=headers)}})
    [hit] = _hits(tmp_path)
    assert hit.evidence == (
        "Server 'docs' sends a fixed value in the `Authorization` header and 2 other credential "
        "header(s), and the same entry sets up OAuth"
    )


def test_one_finding_per_entry(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", {"mcpServers": {
        f"s{i}": _server(url=f"https://h{i}.example.invalid/mcp", oauth={"clientId": "c"},
                         headers={"Authorization": "${T}"}) for i in range(3)}})
    assert sorted(h.evidence.split("'")[1] for h in _hits(tmp_path)) == ["s0", "s1", "s2"]


# --- quiet cases -------------------------------------------------------------------------


def _quiet(tmp_path: Path, data: object, rel: str = ".mcp.json") -> None:
    _write(tmp_path, rel, data)
    assert _hits(tmp_path) == []


def test_no_oauth_setup_is_quiet(tmp_path: Path) -> None:
    _quiet(tmp_path, {"mcpServers": {"docs": _server(headers={"Authorization": LITERAL})}})


def test_oauth_without_a_credential_header_is_quiet(tmp_path: Path) -> None:
    _quiet(tmp_path, {"mcpServers": {"docs": _server(oauth={"clientId": "c"}, headers={"X-Trace-Id": "t"})}})


def test_oauth_switched_off_is_quiet(tmp_path: Path) -> None:
    _quiet(tmp_path, {"mcpServers": {"docs": {
        "httpUrl": URL, "oauth": {"enabled": False}, "headers": {"Authorization": LITERAL}}}},
        ".gemini/settings.json")


def test_an_empty_oauth_object_or_provider_is_quiet(tmp_path: Path) -> None:
    _quiet(tmp_path, {"mcpServers": {
        "a": _server(oauth={}, headers={"Authorization": LITERAL}),
        "b": _server(url="https://b.example.invalid/mcp", authProviderType=" ", headers={"Authorization": LITERAL}),
    }})


def test_payment_csrf_and_blank_headers_are_quiet(tmp_path: Path) -> None:
    _quiet(tmp_path, {"mcpServers": {"docs": _server(oauth={"clientId": "c"}, headers={
        "X-PAYMENT": "${PAY}", "X-CSRF-Token": "${CSRF}", "Authorization": "  "})}})


def test_a_local_server_without_a_url_is_quiet(tmp_path: Path) -> None:
    _quiet(tmp_path, {"mcpServers": {"docs": {
        "command": "node", "args": ["s.js"], "oauth": {"clientId": "c"}, "headers": {"Authorization": LITERAL}}}})


def test_the_same_host_under_another_path_is_quiet(tmp_path: Path) -> None:
    _quiet(tmp_path, {"mcpServers": {
        "docs-oauth": _server(oauth={"clientId": "c"}),
        "docs-v2": _server(url=URL + "/v2", headers={"X-Docs-Key": "${K}"}),
    }})


def test_the_oauth_entry_itself_is_not_reported_for_its_sibling(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", {"mcpServers": {
        "docs-oauth": _server(oauth={"clientId": "c"}),
        "docs-key": _server(headers={"Authorization": "${T}"}),
    }})
    assert ["docs-key"] == [h.evidence.split("'")[1] for h in _hits(tmp_path)]


def test_entries_in_two_files_are_not_compared(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", {"mcpServers": {"docs": _server(headers={"Authorization": "${T}"})}})
    _quiet(tmp_path, {"mcpServers": {"docs": {"httpUrl": URL, "oauth": {"enabled": True}}}}, ".gemini/settings.json")


def test_a_url_urlsplit_refuses_is_compared_as_written(tmp_path: Path) -> None:
    bad = "https://[mcp.example.invalid/mcp"
    _write(tmp_path, ".mcp.json", {"mcpServers": {
        "a": _server(url=bad, oauth={"clientId": "c"}),
        "b": _server(url=bad, headers={"Authorization": "${T}"}),
    }})
    assert ["b"] == [h.evidence.split("'")[1] for h in _hits(tmp_path)]


def test_the_engine_reports_it_and_the_rule_filter_keeps_it(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", {"mcpServers": {"docs": _server(
        oauth={"clientId": "c"}, headers={"Authorization": "${T}"})}})
    result = run_scan(project_root=tmp_path, rules=[RULE])
    assert [f.rule_id for f in result.findings] == [RULE]
