"""AAK-MCP-003 on a literal credential in a server's arguments and headers.

Credentials are built at run time."""

from __future__ import annotations

import json
import random
import string
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit.models import Finding
from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.scanners.mcp_config import scan

_RANDOM = random.Random(43)


def _made(length: int) -> str:
    return "".join(_RANDOM.choice(string.ascii_letters + string.digits) for _ in range(length - 2)) + "q7"


VALUE = _made(24)
SCHEME = "Bear" + "er "
AUTH = "Author" + "ization"


def _hits(root: Path, server: dict[str, Any], name: str = ".mcp.json", key: str = "mcpServers") -> list[Finding]:
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({key: {"srv": server}}, indent=1), encoding="utf-8")
    findings = [f for f in scan(root)[0] if f.rule_id == "AAK-MCP-003"]
    for f in findings:
        assert VALUE not in repr(vars(f))
        assert redact_evidence(f.evidence) == f.evidence
        assert VALUE in target.read_text(encoding="utf-8").splitlines()[(f.line_number or 0) - 1]
    return findings


def _args(*args: str) -> dict[str, Any]:
    return {"command": "node", "args": ["server.js", *args]}


def _headers(**headers: str) -> dict[str, Any]:
    return {"url": "https://mcp.example.invalid/mcp", "headers": {k.replace("_", "-"): v for k, v in headers.items()}}


@pytest.mark.parametrize("args,shown", [
    (("--token", VALUE), "token"),
    (("--api-key=" + VALUE,), "api-key"),
    (("--access-token", VALUE, "--verbose"), "access-token"),
    (("-e", "GITHUB_TOKEN=" + VALUE), "GITHUB_TOKEN"),
    (("--header", AUTH + ": " + SCHEME + VALUE), AUTH),
    (("--header=X-Api-Key: " + VALUE,), "X-Api-Key"),
])
def test_a_literal_credential_in_an_argument_is_reported(tmp_path: Path, args: tuple[str, ...], shown: str) -> None:
    (hit,) = _hits(tmp_path, _args(*args))
    assert hit.evidence == f"Server 'srv' argument {shown} = (hardcoded value)"


@pytest.mark.parametrize("headers", [
    {AUTH: SCHEME + VALUE}, {AUTH.lower(): VALUE}, {"X_Api_Key": VALUE},
    {AUTH: "Basic " + VALUE + "=="}, {"X_Goog_Api_Key": VALUE},
])
def test_a_literal_credential_in_a_header_is_reported(tmp_path: Path, headers: dict[str, str]) -> None:
    (hit,) = _hits(tmp_path, _headers(**headers))
    name = next(iter(headers)).replace("_", "-")
    assert hit.evidence == f"Server 'srv' header {name} = (hardcoded value)"


@pytest.mark.parametrize("name,key", [(".cursor/mcp.json", "mcpServers"), (".vscode/mcp.json", "servers")])
def test_other_clients_files_are_read(tmp_path: Path, name: str, key: str) -> None:
    assert len(_hits(tmp_path, _args("--token", VALUE), name, key)) == 1
    assert len(_hits(tmp_path, _headers(**{AUTH: SCHEME + VALUE}), name, key)) == 1


@pytest.mark.parametrize("value", [
    "${API_TOKEN}", "$API_TOKEN", "${env:API_TOKEN}", "${input:api-token}", "$(cat token.txt)", "<token>", "<your-token-here1>",
    "changeme", "YOUR_API_KEY_HERE_123", "your-api-key-goes-here1", "__CONTEXT7_API_KEY__", "N8N_PUBLIC_API_KEY",
    "example-token-value-1", "dummy-token-value-01", "xxxxxxxxxxxxxxxxxxxx", "/run/secrets/token1234", "read-only-token-mode", "Kq7v9mP2",
    "test-" + "a1b2c3d4e5f6g7h8",
])
def test_references_placeholders_and_words_are_quiet(tmp_path: Path, value: str) -> None:
    target = tmp_path / ".mcp.json"
    servers = {
        "a": _args("--token", value), "b": _args("--api-key=" + value), "c": _args("--header", AUTH + ": " + SCHEME + value),
        "d": _headers(**{AUTH: SCHEME + value}), "e": _headers(X_Api_Key=value),
    }
    target.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    assert [f.evidence for f in scan(tmp_path)[0] if f.rule_id == "AAK-MCP-003"] == []


@pytest.mark.parametrize("server", [
    _args(VALUE),                                 # no option name before it
    _args("--profile", VALUE), _args("--commit=" + VALUE),
    _headers(X_CSRF_Token=VALUE), _headers(X_Payment=VALUE), _headers(X_Request_Id=VALUE),
    {"command": "node", "args": "--token " + VALUE}, {"command": "node", "args": [1, None, ["--token", VALUE]]},
    {"url": "https://mcp.example.invalid/mcp", "headers": [AUTH, VALUE]},
])
def test_other_names_and_shapes_are_quiet(tmp_path: Path, server: dict[str, Any]) -> None:
    assert _hits(tmp_path, server) == []


@pytest.mark.parametrize("length,reported", [(16, True), (15, False)])
def test_the_length_the_limitation_states(tmp_path: Path, length: int, reported: bool) -> None:
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"srv": _args("--token", _made(length))}}), encoding="utf-8")
    assert bool([f for f in scan(tmp_path)[0] if f.rule_id == "AAK-MCP-003"]) is reported


def test_two_servers_with_one_credential_are_each_placed_on_their_own_line(tmp_path: Path) -> None:
    config = {"mcpServers": {n: _args("--token", VALUE) for n in ("one", "two")}}
    text = json.dumps(config, indent=1)
    (tmp_path / ".mcp.json").write_text(text, encoding="utf-8")
    lines = [i for i, line in enumerate(text.splitlines(), 1) if VALUE in line]
    assert sorted(f.line_number or 0 for f in scan(tmp_path)[0] if f.rule_id == "AAK-MCP-003") == lines
