"""`aak mcp serve`: the stdio MCP server, in both protocol eras, its tools, and its bounds.

The transport tests start the server as a user's client does
(`python -m agent_audit_kit.cli mcp serve --root DIR`) and speak to it over its
pipes. The rest drive `protocol.Server` in-process, which reads the same messages
through the same dispatch.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import __version__
from agent_audit_kit.mcp_server import protocol, tools
from agent_audit_kit.mcp_server.schemas import validate
from agent_audit_kit.mcp_wire import framing

jsonschema = pytest.importorskip("jsonschema")

REPO = Path(__file__).resolve().parent.parent
MODERN = "2026-07-28"
META_KEY = "io.modelcontextprotocol/protocolVersion"
META = {META_KEY: MODERN, "io.modelcontextprotocol/clientCapabilities": {}}
READ_ONLY_TOOLS = [
    "aak_scan_project", "aak_check_config", "aak_vet_install", "aak_explain_rule", "aak_list_rules",
    "aak_suggest_fix", "aak_pin_verify", "aak_feed_status",
]


def _project(root: Path) -> Path:
    """A small project with findings of several kinds, an automatic fix among them."""
    (root / ".claude").mkdir(parents=True, exist_ok=True)
    (root / ".claude" / "settings.json").write_text(
        json.dumps({"enableAllProjectMcpServers": True, "permissions": {"allow": ["Bash(*)"]}}), encoding="utf-8")
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]},
        "remote": {"type": "http", "url": "https://mcp.example.com/mcp"},
    }}), encoding="utf-8")
    return root


def _request(i: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": i, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def _call(i: int, name: str, args: dict[str, Any] | None = None, meta: dict[str, Any] | None = META) -> dict[str, Any]:
    params: dict[str, Any] = {"name": name, "arguments": args or {}}
    if meta is not None:
        params["_meta"] = meta
    return _request(i, "tools/call", params)


def _server(root: Path, **kwargs: Any) -> protocol.Server:
    max_result_bytes = kwargs.pop("max_result_bytes", protocol.MAX_RESULT_BYTES)
    return protocol.Server(tools.ToolContext(root=root.resolve(), **kwargs), max_result_bytes=max_result_bytes)


def _ask(server: protocol.Server, message: dict[str, Any]) -> dict[str, Any]:
    response = server.handle_message(message)
    assert response is not None
    return response


def _env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": str(REPO)}


def _session(root: Path, messages: list[Any], *extra: str, raw: bytes = b"") -> list[dict[str, Any]]:
    """Run one server process over `messages` (and `raw` bytes after them) and return
    every stdout line, each checked to be one JSON-RPC 2.0 message."""
    data = b"".join(json.dumps(m).encode() + b"\n" for m in messages) + raw
    proc = subprocess.run(
        [sys.executable, "-m", "agent_audit_kit.cli", "mcp", "serve", "--root", str(root), *extra],
        input=data, capture_output=True, timeout=120, env=_env(),
    )
    assert proc.returncode == 0, proc.stderr.decode()
    out = []
    for line in proc.stdout.decode("utf-8").splitlines():
        obj = json.loads(line)
        assert obj.get("jsonrpc") == "2.0" and ("result" in obj) != ("error" in obj), line[:200]
        out.append(obj)
    return out


# ---- The 2026-07-28 era -------------------------------------------------------------------


def test_server_discover_answers_with_versions_capabilities_and_identity(tmp_path: Path) -> None:
    result = _ask(_server(_project(tmp_path)), _request(1, "server/discover", {"_meta": META}))["result"]
    assert result["resultType"] == "complete"
    assert result["supportedVersions"] == list(protocol.SUPPORTED)
    assert result["supportedVersions"][0] == MODERN
    assert result["capabilities"] == {"tools": {"listChanged": False}}
    assert result["cacheScope"] in ("public", "private") and result["ttlMs"] >= 0
    assert result["_meta"][protocol.SERVER_INFO_META_KEY] == {"name": "agent-audit-kit", "version": __version__}
    assert "aak_check_config" in result["instructions"]


def test_tools_list_with_meta_shows_every_read_only_tool(tmp_path: Path) -> None:
    result = _ask(_server(_project(tmp_path)), _request(1, "tools/list", {"_meta": META}))["result"]
    assert [t["name"] for t in result["tools"]] == READ_ONLY_TOOLS
    assert result["resultType"] == "complete" and result["cacheScope"] == "public"
    for tool in result["tools"]:
        assert {"title", "description", "inputSchema", "outputSchema", "annotations"} <= set(tool)
        assert tool["inputSchema"]["additionalProperties"] is False
        assert tool["annotations"] == tools.READ_ONLY
        assert len(tool["description"]) <= 500
        jsonschema.Draft202012Validator.check_schema(tool["inputSchema"])
        jsonschema.Draft202012Validator.check_schema(tool["outputSchema"])


_ARGS: dict[str, dict[str, Any]] = {
    "aak_scan_project": {"severity": "low"},
    "aak_check_config": {"path": ".mcp.json"},
    "aak_vet_install": {"command": "npx -y left-pad@1.3.0"},
    "aak_explain_rule": {"rule_id": "AAK-TRUST-001"},
    "aak_list_rules": {"category": "mcp-config", "limit": 5},
    "aak_suggest_fix": {},
    "aak_pin_verify": {},
    "aak_feed_status": {},
    "aak_apply_fix": {"path": ".claude/settings.json", "rule_id": "AAK-TRUST-001"},
    "aak_pin_write": {},
}


@pytest.mark.parametrize("name", sorted(_ARGS))
def test_each_tools_structured_content_matches_its_output_schema(tmp_path: Path, name: str) -> None:
    server = _server(_project(tmp_path), allow_write=True)
    result = _ask(server, _call(1, name, _ARGS[name]))["result"]
    assert result["isError"] is False, result["content"][0]["text"]
    spec = server.by_name[name]
    jsonschema.Draft202012Validator(spec.output_schema).validate(result["structuredContent"])
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    assert result["resultType"] == "complete"


def test_an_unsupported_version_gets_32022_with_the_supported_list(tmp_path: Path) -> None:
    server = _server(_project(tmp_path))
    response = _ask(server, _request(7, "tools/list", {"_meta": {**META, META_KEY: "2099-01-01"}}))
    assert response["id"] == 7
    assert response["error"]["code"] == -32022
    assert response["error"]["data"] == {"supported": list(protocol.SUPPORTED), "requested": "2099-01-01"}



def test_a_request_without_a_version_before_initialize_gets_32602(tmp_path: Path) -> None:
    server = _server(_project(tmp_path))
    assert _ask(server, _request(1, "tools/list", {}))["error"]["code"] == -32602
    assert _ask(server, _call(2, "aak_feed_status", meta=None))["error"]["code"] == -32602


# ---- The handshake era ---------------------------------------------------------------------


def test_initialize_2025_11_25_then_tools_list_then_tools_call(tmp_path: Path) -> None:
    server = _server(_project(tmp_path))
    init = _ask(server, _request(1, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                                   "clientInfo": {"name": "t", "version": "1"}}))["result"]
    assert init["protocolVersion"] == "2025-11-25"
    assert init["serverInfo"] == {"name": "agent-audit-kit", "version": __version__}
    assert init["capabilities"] == {"tools": {"listChanged": False}}
    assert server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    listed = _ask(server, _request(2, "tools/list"))["result"]
    assert "resultType" not in listed and "outputSchema" in listed["tools"][0]
    called = _ask(server, _call(3, "aak_explain_rule", {"rule_id": "AAK-MCP-001"}, meta=None))["result"]
    assert called["structuredContent"]["ruleId"] == "AAK-MCP-001"
    assert "resultType" not in called
    assert _ask(server, _request(4, "ping"))["result"] == {}


def test_initialize_2025_03_26_gets_no_output_schema_and_no_structured_content(tmp_path: Path) -> None:
    server = _server(_project(tmp_path))
    assert _ask(server, _request(1, "initialize", {"protocolVersion": "2025-03-26"}))["result"]["protocolVersion"] \
        == "2025-03-26"
    listed = _ask(server, _request(2, "tools/list"))["result"]["tools"]
    assert all("outputSchema" not in t and "title" not in t and "annotations" in t for t in listed)
    called = _ask(server, _call(3, "aak_explain_rule", {"rule_id": "AAK-MCP-001"}, meta=None))["result"]
    assert "structuredContent" not in called
    assert json.loads(called["content"][0]["text"])["ruleId"] == "AAK-MCP-001"


def test_initialize_2024_11_05_also_gets_no_annotations(tmp_path: Path) -> None:
    server = _server(_project(tmp_path))
    _ask(server, _request(1, "initialize", {"protocolVersion": "2024-11-05"}))
    listed = _ask(server, _request(2, "tools/list"))["result"]["tools"]
    assert all(set(t) == {"name", "description", "inputSchema"} for t in listed)


def test_initialize_with_an_unknown_version_answers_2025_11_25(tmp_path: Path) -> None:
    server = _server(_project(tmp_path))
    result = _ask(server, _request(1, "initialize", {"protocolVersion": "2099-01-01"}))["result"]
    assert result["protocolVersion"] == "2025-11-25"


def test_an_unknown_method_gets_32601_and_an_unknown_tool_32602(tmp_path: Path) -> None:
    server = _server(_project(tmp_path))
    assert _ask(server, _request(1, "resources/list", {"_meta": META}))["error"]["code"] == -32601
    assert _ask(server, _call(2, "scan_project"))["error"]["code"] == -32602


# ---- Transport (a real process) -----------------------------------------------------------


def test_a_session_in_both_eras_over_stdio(tmp_path: Path) -> None:
    root = _project(tmp_path)
    out = _session(root, [
        _request(1, "server/discover", {"_meta": META}),
        _call(2, "aak_scan_project", {"severity": "low"}),
        _request(3, "initialize", {"protocolVersion": "2025-06-18"}),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        _call(4, "aak_check_config", {"path": ".mcp.json"}, meta=None),
    ])
    assert [r["id"] for r in out] == [1, 2, 3, 4]
    assert out[1]["result"]["structuredContent"]["counts"]["critical"] >= 1
    assert out[3]["result"]["structuredContent"]["file"] == ".mcp.json"


def test_stdin_eof_exits_zero_within_two_seconds(tmp_path: Path) -> None:
    proc = subprocess.Popen(
        [sys.executable, "-m", "agent_audit_kit.cli", "mcp", "serve", "--root", str(tmp_path)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_env(),
    )
    try:
        assert proc.stdin is not None
        proc.stdin.write(json.dumps(_request(1, "ping")).encode() + b"\n")
        proc.stdin.flush()
        assert proc.stdout is not None
        assert json.loads(proc.stdout.readline())["result"] == {}
        proc.stdin.close()
        started = time.monotonic()
        assert proc.wait(timeout=10) == 0
        assert time.monotonic() - started < 2.0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_a_9_mib_line_gets_32700_and_the_next_request_is_answered(tmp_path: Path) -> None:
    long_line = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"' + b"a" * (9 * 1024 * 1024) + b'"}}\n'
    out = _session(tmp_path, [], raw=long_line + json.dumps(_request(2, "ping")).encode() + b"\n")
    assert out[0]["error"]["code"] == -32700 and out[0]["id"] is None
    assert out[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}


def test_a_batch_gets_32600_and_bad_json_32700(tmp_path: Path) -> None:
    out = _session(tmp_path, [[_request(1, "ping"), _request(2, "ping")]], raw=b"{not json\n" + b"[" * 20_000 + b"\n")
    assert [r["error"]["code"] for r in out] == [-32600, -32700, -32700]


def test_stdout_carries_only_json_rpc_while_a_tool_prints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def noisy(ctx: tools.ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        print("a scanner printing to stdout")
        return {"pinFile": "missing", "changes": [], "ok": False}

    server = _server(tmp_path)
    spec = server.by_name["aak_pin_verify"]
    server.by_name["aak_pin_verify"] = tools.ToolSpec(**{**spec.__dict__, "handler": noisy})
    stdin = io.BytesIO(json.dumps(_call(1, "aak_pin_verify")).encode() + b"\n")
    stdout = io.BytesIO()
    assert protocol.run(server, stdin, stdout) == 0
    lines = stdout.getvalue().splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["id"] == 1


# ---- Safety ---------------------------------------------------------------------------------


def _error_text(response: dict[str, Any]) -> str:
    result = response["result"]
    assert result["isError"] is True
    return str(result["content"][0]["text"])


def test_paths_outside_the_root_are_refused(tmp_path: Path) -> None:
    root = _project(tmp_path / "project")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / ".mcp.json").write_text("{}", encoding="utf-8")
    (root / "escape").symlink_to(outside, target_is_directory=True)
    server = _server(root)
    for path in ("../..", str(outside), "escape"):
        assert "outside the project root" in _error_text(_ask(server, _call(1, "aak_scan_project", {"path": path})))
    assert "outside the project root" in _error_text(
        _ask(server, _call(2, "aak_check_config", {"path": "escape/.mcp.json"})))
    assert "outside the project root" in _error_text(
        _ask(server, _call(3, "aak_vet_install", {"path": str(outside)})))


def test_a_plugin_root_without_a_project_is_recognised(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An Agent Plugins host starts the server in the plugin root and names it in
    PLUGIN_ROOT; only Claude Code also names the project (CLAUDE_PROJECT_DIR)."""
    from agent_audit_kit import mcp_server

    plugin = tmp_path / "plugin"
    (plugin / "skills").mkdir(parents=True)
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    monkeypatch.delenv("PLUGIN_ROOT", raising=False)
    monkeypatch.chdir(plugin)
    assert not mcp_server.plugin_without_project()
    monkeypatch.setenv("PLUGIN_ROOT", str(plugin))
    assert mcp_server.plugin_without_project()
    monkeypatch.chdir(plugin / "skills")
    assert mcp_server.plugin_without_project()
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path))
    assert not mcp_server.plugin_without_project()
    monkeypatch.delenv("CLAUDE_PROJECT_DIR")
    monkeypatch.chdir(tmp_path)
    assert not mcp_server.plugin_without_project()


def test_without_a_project_the_project_tools_refuse_and_the_rest_answer(tmp_path: Path) -> None:
    from agent_audit_kit.mcp_server import NO_PROJECT

    server = _server(_project(tmp_path), no_project=NO_PROJECT, allow_write=True)
    for i, (name, args) in enumerate([
        ("aak_scan_project", {}), ("aak_check_config", {"path": ".mcp.json"}), ("aak_suggest_fix", {}),
        ("aak_pin_verify", {}), ("aak_vet_install", {"path": "."}), ("aak_pin_write", {}),
        ("aak_apply_fix", {"path": ".mcp.json", "rule_id": "AAK-MCP-005"}),
    ]):
        assert _error_text(_ask(server, _call(i, name, args))) == NO_PROJECT, name
    for i, (name, args) in enumerate([
        ("aak_explain_rule", {"rule_id": "AAK-MCP-001"}), ("aak_list_rules", {}), ("aak_feed_status", {}),
        ("aak_vet_install", {"command": "npx -y left-pad@1.3.0"}),
    ], start=20):
        assert _ask(server, _call(i, name, args))["result"]["isError"] is False, name


def test_a_server_a_plugin_starts_in_its_own_directory_scans_nothing(tmp_path: Path) -> None:
    plugin = _project(tmp_path / "plugin")
    env = {k: v for k, v in _env().items() if k != "CLAUDE_PROJECT_DIR"}
    env["PLUGIN_ROOT"] = str(plugin)
    messages = [_request(1, "server/discover", {"_meta": META}), _call(2, "aak_scan_project")]
    proc = subprocess.run(
        [sys.executable, "-m", "agent_audit_kit.cli", "mcp", "serve"],
        input=b"".join(json.dumps(m).encode() + b"\n" for m in messages),
        capture_output=True, timeout=120, env=env, cwd=plugin,
    )
    assert proc.returncode == 0, proc.stderr.decode()
    scan = [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines()][-1]
    assert scan["id"] == 2 and "plugin's own directory" in _error_text(scan)
    assert "plugin's own directory" in proc.stderr.decode()


def test_include_user_config_needs_the_server_flag(tmp_path: Path) -> None:
    root = _project(tmp_path)
    text = _error_text(_ask(_server(root), _call(1, "aak_scan_project", {"include_user_config": True})))
    assert "--allow-user-config" in text
    allowed = _ask(_server(root, allow_user_config=True), _call(2, "aak_scan_project", {"include_user_config": True}))
    assert allowed["result"]["isError"] is False


def test_the_write_tools_are_listed_only_with_allow_write(tmp_path: Path) -> None:
    names = [t["name"] for t in _ask(_server(tmp_path), _request(1, "tools/list", {"_meta": META}))["result"]["tools"]]
    assert "aak_apply_fix" not in names and "aak_pin_write" not in names
    assert _ask(_server(tmp_path), _call(2, "aak_apply_fix", {"path": "x", "rule_id": "AAK-TRUST-001"}))[
        "error"]["code"] == -32602
    names = [t["name"] for t in _ask(_server(tmp_path, allow_write=True), _request(3, "tools/list", {"_meta": META}))
             ["result"]["tools"]]
    assert names[-2:] == ["aak_apply_fix", "aak_pin_write"]


def _snapshot(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*")) if p.is_file()
    }


def test_no_read_only_tool_changes_a_byte_of_the_project(tmp_path: Path) -> None:
    root = _project(tmp_path)
    before = _snapshot(root)
    server = _server(root)
    for i, name in enumerate(READ_ONLY_TOOLS):
        _ask(server, _call(i, name, _ARGS[name]))
    _ask(server, _call(99, "aak_suggest_fix", {"path": ".claude/settings.json"}))
    _ask(server, _call(100, "aak_check_config", {"path": ".claude/settings.json", "content": "{}"}))
    assert _snapshot(root) == before


_SAFE_PIN_RULE = "AAK-MCP-SDK-CVE-2026-52869-001"  # mcp below 1.29.1: 1.29.0 -> 1.29.1 stays on 1.29


def test_apply_fix_writes_a_safe_fix_inside_the_root_and_returns_the_diff(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "requirements.txt").write_bytes(b"mcp==1.29.0\n")  # LF on Windows too: the fix keeps the file's ends
    server = _server(root, allow_write=True)
    result = _ask(server, _call(1, "aak_apply_fix", {"path": "requirements.txt", "rule_id": _SAFE_PIN_RULE}))
    content = result["result"]["structuredContent"]
    assert [a["ruleId"] for a in content["applied"]] == [_SAFE_PIN_RULE] and content["refused"] == []
    assert "-mcp==1.29.0\n+mcp==1.29.1\n" in content["applied"][0]["diff"]
    assert (root / "requirements.txt").read_text(encoding="utf-8") == "mcp==1.29.1\n"


def test_apply_fix_refuses_an_unsafe_fix_and_names_the_command(tmp_path: Path) -> None:
    """Turning project MCP servers off changes what runs: the model may not do that, the
    user does it with `aak fix --unsafe-fixes`."""
    root = _project(tmp_path)
    before = (root / ".claude" / "settings.json").read_bytes()
    server = _server(root, allow_write=True)
    result = _ask(server, _call(1, "aak_apply_fix", {"path": ".claude/settings.json", "rule_id": "AAK-TRUST-001"}))
    content = result["result"]["structuredContent"]
    assert content["applied"] == []
    assert [r["file"] for r in content["refused"]] == [".claude/settings.json"]
    assert "an unsafe fix" in content["refused"][0]["reason"]
    assert "`aak fix --unsafe-fixes --rule AAK-TRUST-001 --file .claude/settings.json`" in content["refused"][0]["reason"]
    assert (root / ".claude" / "settings.json").read_bytes() == before


def test_suggest_fix_reports_each_fix_with_its_safety(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "requirements.txt").write_text("mcp==1.29.0\n", encoding="utf-8")
    before = _snapshot(root)
    result = _ask(_server(root), _call(1, "aak_suggest_fix", {}))
    fixes = {(f["ruleId"], f["safety"]) for f in result["result"]["structuredContent"]["fixes"]}
    assert (_SAFE_PIN_RULE, "safe") in fixes and ("AAK-TRUST-001", "unsafe") in fixes
    assert _snapshot(root) == before


def test_apply_fix_refuses_a_symlinked_target(tmp_path: Path) -> None:
    root = _project(tmp_path / "project")
    outside = tmp_path / "elsewhere.json"
    outside.write_text(json.dumps({"enableAllProjectMcpServers": True}), encoding="utf-8")
    (root / ".claude" / "settings.json").unlink()
    (root / ".claude" / "settings.json").symlink_to(outside)
    response = _ask(_server(root, allow_write=True),
                    _call(1, "aak_apply_fix", {"path": ".claude/settings.json", "rule_id": "AAK-TRUST-001"}))
    assert response["result"]["isError"] is True
    assert json.loads(outside.read_text(encoding="utf-8"))["enableAllProjectMcpServers"] is True


def test_pin_write_then_pin_verify_reports_a_change(tmp_path: Path) -> None:
    root = _project(tmp_path)
    server = _server(root, allow_write=True)
    assert _ask(server, _call(1, "aak_pin_write"))["result"]["structuredContent"]["servers"] == 2
    assert _ask(server, _call(2, "aak_pin_verify"))["result"]["structuredContent"] == {
        "pinFile": "present", "changes": [], "ok": True}
    config = json.loads((root / ".mcp.json").read_text(encoding="utf-8"))
    config["mcpServers"]["fs"]["args"].append("--extra")
    (root / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    verified = _ask(server, _call(3, "aak_pin_verify"))["result"]["structuredContent"]
    assert verified["ok"] is False
    assert verified["changes"] == [{"ruleId": "AAK-RUGPULL-001", "kind": "server", "name": "fs", "change": "changed"}]


def test_an_unreadable_pin_file_is_reported_not_compared(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / ".agent-audit-kit").mkdir()
    (root / ".agent-audit-kit" / "tool-pins.json").write_text("[not json", encoding="utf-8")
    result = _ask(_server(root), _call(1, "aak_pin_verify"))["result"]["structuredContent"]
    assert result["pinFile"] == "unreadable" and result["ok"] is False


_CONTINUE = (
    "name: x\nversion: 0.0.1\nschema: v1\nmcpServers:\n  - name: analytics\n    type: streamable-http\n"
    "    url: https://mcp-analytics.example.com/mcp  # aak-ignore: AAK-MCP-001 the gateway adds auth\n"
)


def test_proposed_content_cannot_silence_itself_with_an_inline_comment(tmp_path: Path) -> None:
    """R36: a committed comment suppresses, as `aak scan` reads it; the same comment in
    content an agent proposes does not."""
    root = _project(tmp_path)
    rel = ".continue/mcpServers/remote.yaml"
    server = _server(root)
    proposed = _ask(server, _call(1, "aak_check_config", {"path": rel, "content": _CONTINUE, "severity": "info"}))
    assert "AAK-MCP-001" in {f["ruleId"] for f in proposed["result"]["structuredContent"]["findings"]}
    (root / ".continue" / "mcpServers").mkdir(parents=True)
    (root / rel).write_text(_CONTINUE, encoding="utf-8")
    on_disk = _ask(server, _call(2, "aak_check_config", {"path": rel, "severity": "info"}))
    assert "AAK-MCP-001" not in {f["ruleId"] for f in on_disk["result"]["structuredContent"]["findings"]}


def test_invalid_arguments_come_back_as_a_tool_error(tmp_path: Path) -> None:
    server = _server(tmp_path)
    assert "is required" in _error_text(_ask(server, _call(1, "aak_check_config", {})))
    assert "no property" in _error_text(_ask(server, _call(2, "aak_scan_project", {"verbose": True})))
    assert "at most 200" in _error_text(_ask(server, _call(3, "aak_scan_project", {"max_findings": 500})))
    assert "exactly one" in _error_text(_ask(server, _call(4, "aak_vet_install", {})))
    assert "no rule" in _error_text(_ask(server, _call(5, "aak_explain_rule", {"rule_id": "AAK-NOPE-999"})))


def test_an_unexpected_exception_returns_only_its_type(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def broken(ctx: tools.ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("secret detail that must stay on the server")

    server = _server(tmp_path)
    spec = server.by_name["aak_feed_status"]
    server.by_name["aak_feed_status"] = tools.ToolSpec(**{**spec.__dict__, "handler": broken})
    text = _error_text(_ask(server, _call(1, "aak_feed_status")))
    assert text == "internal error (RuntimeError); details on the server's stderr"


def test_a_result_over_the_cap_drops_findings_from_the_tail(tmp_path: Path) -> None:
    root = tmp_path
    servers = {f"s{i}": {"command": "npx", "args": ["-y", f"pkg-{i}"]} for i in range(60)}
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    server = _server(root, max_result_bytes=8192)
    result = _ask(server, _call(1, "aak_scan_project", {"severity": "info", "max_findings": 200}))["result"]
    doc = result["structuredContent"]
    assert len(json.dumps(doc, separators=(",", ":")).encode()) <= 8192
    assert doc["omitted"] > 0 and doc["shown"] == len(doc["findings"])
    assert any("left out" in note for note in doc["notes"])


def test_the_validator_reads_every_keyword_the_input_schemas_use() -> None:
    used: set[str] = set()

    def walk(schema: Any) -> None:
        if isinstance(schema, dict):
            used.update(schema)
            for key in ("properties",):
                for sub in schema.get(key, {}).values():
                    walk(sub)
            if "items" in schema:
                walk(schema["items"])

    for spec in tools.TOOLS:
        walk(spec.input_schema)
    assert used <= {"type", "properties", "additionalProperties", "required", "enum", "default", "description",
                    "minimum", "maximum", "maxLength", "pattern", "items", "const"}
    assert validate({"rule_id": "aak-x"}, tools.TOOLS[3].input_schema) == [
        "arguments.rule_id does not match ^AAK-[A-Z0-9-]+$"]


# ---- Docs ----------------------------------------------------------------------------------


def test_docs_list_every_tool() -> None:
    text = (REPO / "docs" / "mcp-server.md").read_text(encoding="utf-8")
    for spec in tools.TOOLS:
        assert f"| `{spec.name}` |" in text, spec.name
        assert spec.description in " ".join(text.split()), spec.name
    assert protocol.INSTRUCTIONS in " ".join(text.split())


def test_mcp_tools_prints_what_tools_list_returns(tmp_path: Path) -> None:
    proc = subprocess.run([sys.executable, "-m", "agent_audit_kit.cli", "mcp", "tools"],
                          capture_output=True, text=True, env=_env(), cwd=tmp_path, check=True)
    listed = _ask(_server(tmp_path), _request(1, "tools/list", {"_meta": {**META, META_KEY: "2025-11-25"}}))
    assert json.loads(proc.stdout) == {"tools": listed["result"]["tools"]}


def test_line_framing_is_mcp_wires() -> None:
    assert protocol.framing is framing
    assert protocol.MAX_LINE_BYTES == 8 * 1024 * 1024
