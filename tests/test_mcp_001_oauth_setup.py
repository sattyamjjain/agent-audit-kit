"""AAK-MCP-001: an entry that sets up OAuth itself declares a scheme (ruling of 2026-12-20).

Claude Code's `.mcp.json` takes an `oauth` object (`clientId`, `callbackPort`); Gemini
CLI an `oauth` block with `enabled` and an `authProviderType`. The client runs OAuth when
it connects, so the config declares how the server is reached, as a credential header
would. Kept apart from tests/test_mcp_config.py, whose header fixtures beside the word
OAuth would make the repository's own scan read that file as OAuth client code.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit.scanners.mcp_config import scan

_OAUTH_URL = "https://mcp.example.invalid/mcp"


def _write_servers(root: Path, rel: str, servers: dict[str, Any]) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")


def _mcp_001(root: Path) -> list[str]:
    findings, _ = scan(root)
    return [f.evidence for f in findings if f.rule_id == "AAK-MCP-001"]


@pytest.mark.parametrize(("rel", "entry"), [
    pytest.param(".gemini/settings.json",
                 {"httpUrl": _OAUTH_URL, "oauth": {"enabled": True, "clientId": "docs"}},
                 id="gemini-oauth-enabled"),
    pytest.param(".gemini/settings.json", {"httpUrl": _OAUTH_URL, "oauth": {"clientId": "docs"}},
                 id="gemini-oauth-without-enabled"),
    pytest.param(".gemini/settings.json",
                 {"httpUrl": _OAUTH_URL, "authProviderType": "dynamic_discovery"},
                 id="gemini-auth-provider-type"),
    pytest.param(".mcp.json",
                 {"type": "http", "url": _OAUTH_URL, "oauth": {"clientId": "docs", "callbackPort": 8765}},
                 id="claude-code-oauth"),
])
def test_an_entry_that_sets_up_oauth_declares_a_scheme(
    tmp_path: Path, rel: str, entry: dict[str, Any],
) -> None:
    _write_servers(tmp_path, rel, {"docs": entry})
    assert _mcp_001(tmp_path) == []


@pytest.mark.parametrize(("rel", "entry"), [
    pytest.param(".gemini/settings.json",
                 {"httpUrl": _OAUTH_URL, "oauth": {"enabled": False, "clientId": "docs"}},
                 id="gemini-oauth-switched-off"),
    pytest.param(".gemini/settings.json", {"httpUrl": _OAUTH_URL, "oauth": {}}, id="empty-oauth"),
    pytest.param(".gemini/settings.json", {"httpUrl": _OAUTH_URL, "oauth": True}, id="oauth-not-an-object"),
    pytest.param(".gemini/settings.json", {"httpUrl": _OAUTH_URL, "authProviderType": "  "},
                 id="blank-auth-provider-type"),
    pytest.param(".gemini/settings.json", {"httpUrl": _OAUTH_URL}, id="gemini-no-oauth"),
    pytest.param(".mcp.json", {"type": "http", "url": _OAUTH_URL}, id="claude-code-no-oauth"),
])
def test_an_entry_without_an_oauth_setup_still_fires(
    tmp_path: Path, rel: str, entry: dict[str, Any],
) -> None:
    _write_servers(tmp_path, rel, {"docs": entry})
    assert len(_mcp_001(tmp_path)) == 1


def test_an_oauth_setup_covers_only_its_own_entry(tmp_path: Path) -> None:
    """The State of MCP corpus's one `oauth` object sits beside remote servers with
    no credential, so that config keeps its other findings."""
    _write_servers(tmp_path, ".mcp.json", {
        "signed": {"type": "http", "url": _OAUTH_URL, "oauth": {"clientId": "docs"}},
        "open": {"type": "http", "url": "https://open.example.invalid/mcp"},
    })
    hits = _mcp_001(tmp_path)
    assert len(hits) == 1 and hits[0].startswith("Server 'open'")


def test_a_fixed_key_beside_an_oauth_setup_is_left_to_oauth_011(tmp_path: Path) -> None:
    key = "sk-live-" + "q7Zp" * 8  # built from pieces so the repository's own scan never reads one
    _write_servers(tmp_path, ".mcp.json", {"docs": {
        "type": "http", "url": _OAUTH_URL, "oauth": {"clientId": "docs"}, "headers": {"X-Docs-Key": key}}})
    findings, _ = scan(tmp_path)
    ids = {f.rule_id for f in findings}
    assert "AAK-MCP-001" not in ids
    assert "AAK-OAUTH-011" in ids
