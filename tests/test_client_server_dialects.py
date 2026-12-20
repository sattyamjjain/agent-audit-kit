"""Two clients' servers the MCP rules did not read: Goose's YAML and Gemini's `httpUrl`.

`mcp_config` listed Goose's `.config/goose/config.yaml` but parsed it as JSON, so
every Goose config failed the parse and was skipped: a probe with a Goose YAML
returned zero scanned files. Gemini CLI connects a streamable-HTTP server at its
`httpUrl`, and the rules read `url`, so `{"httpUrl": "http://10.0.0.5:8080/mcp"}`
in `.gemini/settings.json` produced no finding from `mcp_config` or
`transport_security`. Both now reach the rules through the dialect reader,
`scanners._mcp_dialects`, which every MCP reader reads servers through; these
probes stay as its regression tests.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from agent_audit_kit.discovery import discover_agents
from agent_audit_kit.engine import run_scan
from agent_audit_kit.scanners import mcp_config, transport_security
from agent_audit_kit.scanners._helpers import mcp_server_maps
from agent_audit_kit.scanners._mcp_dialects import dialect_of, goose_server_maps, server_maps

FIXTURES = Path(__file__).parent / "fixtures" / "client_dialects"
GOOSE = ".config/goose/config.yaml"
GEMINI = ".gemini/settings.json"

# The server rules these two readers own; AAK-MCP-ATTEST-001 fires on nearly
# every server and is left out of the negative cases.
_SERVER_RULES = ("AAK-MCP-0", "AAK-TRANSPORT-")


def client_server_maps(data: object, path: Path) -> list[tuple[str, dict]]:
    """The maps the dialect reader gives a parsed `data` at `path`, as `(key, servers)`."""
    return [(smap.key, smap.servers) for smap in server_maps(data, path, dialect_of(path))]


def _server_findings(project: Path) -> Counter[str]:
    findings = run_scan(project_root=project).findings
    return Counter(f.rule_id for f in findings if f.rule_id.startswith(_SERVER_RULES))


# --- Goose -------------------------------------------------------------------


def test_a_vulnerable_goose_config_gets_the_mcp_and_transport_findings() -> None:
    assert _server_findings(FIXTURES / "goose" / "vulnerable") == Counter({
        "AAK-MCP-001": 1,        # remote-tools: no auth header
        "AAK-MCP-003": 1,        # filesystem: literal SERVICE_API_KEY in envs
        "AAK-MCP-005": 1,        # filesystem: npx
        "AAK-MCP-009": 1,        # remote-tools: 10.0.0.6
        "AAK-MCP-010": 1,        # filesystem: "/"
        "AAK-TRANSPORT-001": 1,  # remote-tools: http://
    })
    # The unpinned package is AAK-SUPPLY-001's now that every MCP reader reads Goose's
    # config, and it stands AAK-MCP-007 down on the same launch, as on a `.mcp.json`.
    supply = [f for f in run_scan(project_root=FIXTURES / "goose" / "vulnerable").findings
              if f.rule_id == "AAK-SUPPLY-001"]
    assert [f.evidence.split(" (")[0] for f in supply] == [
        "Server 'filesystem' arg: @modelcontextprotocol/server-filesystem"
    ]


def test_a_safe_goose_config_gets_no_server_finding() -> None:
    assert _server_findings(FIXTURES / "goose" / "negative") == Counter()


def test_goose_findings_are_placed_on_their_lines() -> None:
    findings = run_scan(project_root=FIXTURES / "goose" / "vulnerable").findings
    lines = {(f.rule_id, f.line_number) for f in findings if f.file_path == GOOSE}
    raw = (FIXTURES / "goose" / "vulnerable" / GOOSE).read_text().splitlines()
    uri_line = next(i for i, line in enumerate(raw, 1) if "uri:" in line)
    assert ("AAK-TRANSPORT-001", uri_line) in lines
    assert ("AAK-MCP-001", uri_line) in lines
    # Keyed by the extension's name, written `filesystem:` in YAML, not `"filesystem"`.
    name_line = next(i for i, line in enumerate(raw, 1) if line.strip() == "filesystem:")
    assert ("AAK-MCP-ATTEST-001", name_line) in lines


def test_the_goose_config_is_counted_as_scanned() -> None:
    root = FIXTURES / "goose" / "negative"
    for module in (mcp_config, transport_security):
        _findings, files = module.scan(root)
        assert GOOSE in files, module.__name__


def test_the_goose_mapping_follows_goose_field_names() -> None:
    data = {"extensions": {
        "developer": {"type": "builtin", "name": "developer"},
        "computer": {"type": "platform", "name": "computercontroller"},
        "fs": {"type": "stdio", "cmd": "uvx", "args": ["mcp-fs"], "env_keys": ["A_TOKEN", 3],
               "envs": {"A_TOKEN": "literal", "PORT": 8080}},
        "remote": {"type": "streamable_http", "uri": "https://r.example/mcp", "headers": {"X": "y"}},
        "broken": {"type": "stdio", "cmd": ["npx"], "args": "x", "uri": 5},
        "note": "not a mapping",
    }}
    assert goose_server_maps(data) == [("extensions", {
        "fs": {"type": "stdio", "command": "uvx", "args": ["mcp-fs"], "env": {"A_TOKEN": "literal", "PORT": 8080}},
        "remote": {"type": "streamable_http", "url": "https://r.example/mcp", "headers": {"X": "y"}},
        "broken": {"type": "stdio"},
    })]
    keyring_only = {"extensions": {"gh": {"type": "stdio", "cmd": "gh-mcp", "env_keys": ["GITHUB_TOKEN"]}}}
    assert goose_server_maps(keyring_only)[0][1]["gh"]["env"] == {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}


@pytest.mark.parametrize("data", [None, [], {"extensions": []}, {"mcpServers": {"a": {"command": "x"}}}])
def test_a_goose_config_without_an_extensions_map_has_no_servers(data: object) -> None:
    assert goose_server_maps(data) == []


def test_an_invalid_goose_yaml_is_reported_once_without_a_crash(tmp_path: Path) -> None:
    """No scanner crashes on it, and it is not a clean result either: the MCP
    config reader reports it once as a file that does not parse as YAML (LFD126
    brief item 2, `tests/test_unread_agent_configs.py`), and no other scanner
    reports it."""
    target = tmp_path / GOOSE
    target.parent.mkdir(parents=True)
    target.write_text("extensions:\n  fs: [unclosed\n")
    result = run_scan(project_root=tmp_path)
    unread = [f.evidence for f in result.findings if f.rule_id == "AAK-INTERNAL-SCANNER-FAIL"]
    assert len(unread) == 1
    assert unread[0].startswith("scanner='MCP configuration' error=RefusedFile: ")
    assert "does not parse as YAML: " in unread[0]
    for module in (mcp_config, transport_security):
        assert module.scan(tmp_path) == ([], set())


def test_only_the_goose_path_is_read_as_goose(tmp_path: Path) -> None:
    """A JSON config never takes Goose's mapping, and Goose's never takes the JSON one."""
    goose_shaped = {"extensions": {"fs": {"type": "stdio", "cmd": "npx"}}}
    assert client_server_maps(goose_shaped, tmp_path / ".mcp.json") == []
    json_shaped = {"mcpServers": {"fs": {"command": "npx"}}}
    assert client_server_maps(json_shaped, tmp_path / GOOSE) == []


def test_discover_counts_the_goose_servers(tmp_path: Path) -> None:
    target = tmp_path / GOOSE
    target.parent.mkdir(parents=True)
    target.write_text((FIXTURES / "goose" / "vulnerable" / GOOSE).read_text())
    goose = [a for a in discover_agents(project_root=tmp_path) if a.name == "Goose"]
    assert len(goose) == 1
    assert goose[0].config_files == [str(target)]
    assert goose[0].mcp_server_count == 2  # the builtin developer extension starts no server


# --- Gemini httpUrl ----------------------------------------------------------


def test_gemini_httpurl_servers_get_the_url_findings() -> None:
    assert _server_findings(FIXTURES / "gemini_httpurl" / "vulnerable") == Counter({
        "AAK-MCP-001": 2,        # neither server sends a credential header
        "AAK-MCP-009": 1,        # internal: 10.0.0.5
        "AAK-TRANSPORT-001": 2,  # both http://, and `both`'s https `url` is not where Gemini connects
    })


def test_gemini_reads_httpurl_first_and_an_empty_one_falls_back_to_url() -> None:
    assert _server_findings(FIXTURES / "gemini_httpurl" / "negative") == Counter()


def test_the_httpurl_finding_is_the_same_as_the_url_finding(tmp_path: Path) -> None:
    """The one server, written with `httpUrl` and with `url`, gets the same
    findings with the same evidence and line."""
    def findings(key: str) -> list[tuple[str, str, int | None]]:
        root = tmp_path / key
        (root / ".gemini").mkdir(parents=True, exist_ok=True)
        (root / GEMINI).write_text(json.dumps({"mcpServers": {"r": {key: "http://10.0.0.5:8080/mcp?token=abc"}}}, indent=2))
        return sorted((f.rule_id, f.evidence, f.line_number) for f in run_scan(project_root=root).findings
                      if f.rule_id.startswith(_SERVER_RULES))

    assert findings("httpUrl") == findings("url")
    assert {rule for rule, _, _ in findings("httpUrl")} == {
        "AAK-MCP-001", "AAK-MCP-009", "AAK-TRANSPORT-001", "AAK-TRANSPORT-004",
    }


def test_httpurl_is_read_in_gemini_settings_only(tmp_path: Path) -> None:
    """Claude Code and the other JSON clients ignore `httpUrl`, so it is not read
    there, and `mcp_server_maps` itself, which every other reader calls, is unchanged."""
    data = {"mcpServers": {"r": {"httpUrl": "http://10.0.0.5:8080/mcp"}}}
    assert client_server_maps(data, tmp_path / ".mcp.json") == [("mcpServers", data["mcpServers"])]
    assert client_server_maps(data, tmp_path / GEMINI)[0][1]["r"]["url"] == "http://10.0.0.5:8080/mcp"
    assert "url" not in mcp_server_maps(data, tmp_path / GEMINI)[0][1]["r"]
    (tmp_path / ".mcp.json").write_text(json.dumps(data))
    assert _server_findings(tmp_path) == Counter()
