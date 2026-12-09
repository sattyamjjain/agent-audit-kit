"""`aak discover` machine-wide: the discover-v2 inventory and its JSON.

HOME is an empty directory and the system rows look below an empty stand-in for
the file system's root (the autouse `_isolated_home` fixture); each test builds
the client files it expects at run time (`tests/_host_probes.py`).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

import jsonschema
import pytest
from click.testing import CliRunner

from agent_audit_kit import __version__, discovery, surfaces
from agent_audit_kit.cli import cli

from _host_probes import build_home, concrete

REPO = Path(__file__).resolve().parent.parent
SCHEMA = json.loads((REPO / "schema" / "discover-v2.schema.json").read_text(encoding="utf-8"))

#: The clients the inventory must find in a home holding each one's user configs.
CLIENTS = (
    "claude-code", "claude-desktop", "cursor", "vscode-copilot", "openai-codex", "gemini-cli", "devin-desktop",
    "kiro", "cline", "zed", "opencode", "goose", "continue", "amp",
)

_HOMES = {
    "darwin": PurePosixPath("/Users/alice"),
    "linux": PurePosixPath("/home/alice"),
    "win32": PureWindowsPath("C:/Users/alice"),
}


def _home() -> Path:
    return Path(os.environ["HOME"])


def _discover(*args: str) -> Any:
    return CliRunner().invoke(cli, ["discover", *args])


def _json(*args: str) -> dict[str, Any]:
    result = _discover(*args, "--format", "json")
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    jsonschema.validate(payload, SCHEMA)
    return payload


# ---- Per OS, from the table alone (pure) -------------------------------------


@pytest.mark.parametrize("os_name", sorted(surfaces.ALL_OS))
def test_every_user_and_system_row_resolves_on_its_os(os_name: str) -> None:
    """Each row of an OS expands to an absolute path there: a user row inside the home
    (or `%APPDATA%`), a system row outside it. No client's file is left unplaceable."""
    home = _HOMES[os_name]
    env = {"APPDATA": "C:\\Users\\alice\\AppData\\Roaming", "ProgramData": "C:\\ProgramData"} if os_name == "win32" else {}
    seen: set[str] = set()
    for surface in surfaces.rows(os_name=os_name):
        if surface.scope == "project":
            continue
        expanded = surfaces.expand(surface.pattern, os_name=os_name, env=env, home=home)
        assert expanded is not None, (os_name, surface.pattern)
        assert expanded.is_absolute(), (os_name, surface.pattern)
        under_home = str(expanded).lower().startswith(str(home).lower())
        assert under_home == (surface.scope == "user"), (os_name, surface.pattern, str(expanded))
        seen.add(surface.client)
    assert set(CLIENTS) - {"cline"} <= seen if os_name == "win32" else set(CLIENTS) <= seen


# ---- On this OS, real files in the fake home ------------------------------------


def test_discover_finds_every_clients_user_configs() -> None:
    written = build_home(_home(), surfaces._SYSTEM_ROOT, read_only=False)
    inv = discovery.inventory()
    paths = {f.path for f in inv.surfaces}
    assert {p.as_posix() for p in written} <= paths
    here = {s.client for s in surfaces.rows(os_name=surfaces.current_os()) if s.scope != "project"}
    assert {f.client_id for f in inv.surfaces} >= set(CLIENTS) & here
    assert inv.scope == "machine"
    cursor = next(f for f in inv.surfaces if f.path == (_home() / ".cursor" / "mcp.json").as_posix())
    assert cursor.parse == "ok" and cursor.scanned
    assert [(s.name, s.transport, s.launcher, s.package, s.host) for s in cursor.mcp_servers] == [
        ("remote", "http", "", "", "10.0.0.5"), ("local", "stdio", "npx", "some-mcp-server", ""),
    ]
    kiro = next(f for f in inv.surfaces if f.client_id == "kiro" and f.kind == "hooks")
    assert (kiro.hook_count, kiro.hook_events) == (1, ["PreToolUse"])


def test_the_json_validates_and_lists_the_top_clients() -> None:
    build_home(_home(), surfaces._SYSTEM_ROOT, read_only=False)
    payload = _json()
    assert payload["schemaVersion"] == "discover-v2"
    assert payload["tool"] == {"name": "agent-audit-kit", "version": __version__}
    assert payload["scope"] == "machine" and payload["projectRoot"] is None
    ids = [c["id"] for c in payload["clients"]]
    assert ids == [c.id for c in surfaces.CLIENTS if c.id in ids], "table order"
    here = {s.client for s in surfaces.rows(os_name=surfaces.current_os()) if s.scope != "project"}
    assert set(CLIENTS) & here <= set(ids)
    assert payload["summary"]["clients"] == len(ids)
    assert payload["summary"]["mcpServers"] > 10
    assert payload["summary"]["hooks"] >= 5


def test_the_removed_keys_are_gone_and_clients_lists_the_same_files(tmp_path: Path) -> None:
    """0.9.0 removed `count` and `agents` (discover-v2). Every file `discover_agents`,
    the list they came from, finds is a surface in `clients`, scanned exactly when
    that list put it in `config_files`."""
    build_home(_home())
    project = tmp_path / "project"
    (project / ".cursor").mkdir(parents=True)
    (project / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {"a": {"command": "x"}}}))
    (project / ".goose").mkdir()
    (project / ".goose" / "config.json").write_text("{}")
    payload = _json(str(project))
    assert "count" not in payload and "agents" not in payload
    assert "count" not in SCHEMA["properties"] and "agents" not in SCHEMA["properties"]
    assert payload["scope"] == "project+machine"
    project_files = [s for c in payload["clients"] for s in c["surfaces"] if s["scope"] == "project"]
    root = project.resolve()
    assert {s["path"]: s["scanned"] for s in project_files} == {
        (root / ".cursor" / "mcp.json").as_posix(): True, (root / ".goose" / "config.json").as_posix(): False,
    }
    surfaces_by_path = {s["path"]: s for c in payload["clients"] for s in c["surfaces"]}
    for agent in discovery.discover_agents(root):
        for listed, scanned in ((agent.config_files, True), (agent.not_scanned_files, False)):
            for file in listed:
                assert surfaces_by_path[Path(file).as_posix()]["scanned"] is scanned, file


def test_redact_identity_hashes_names_and_shortens_home_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    build_home(_home())
    monkeypatch.setattr("platform.node", lambda: "dev-laptop")
    monkeypatch.setattr("getpass.getuser", lambda: "alice")
    plain = _json()
    assert plain["host"]["name"] == "dev-laptop" and plain["user"]["name"] == "alice"
    redacted = _json("--redact-identity")
    text = json.dumps(redacted)
    assert "dev-laptop" not in text and "alice" not in text and _home().as_posix() not in text
    assert redacted["host"]["name"].startswith("sha256:") and len(redacted["host"]["name"]) == 19
    assert redacted["user"] == {"name": redacted["user"]["name"], "home": "~"}
    paths = [s["path"] for c in redacted["clients"] for s in c["surfaces"]]
    assert paths and all(p.startswith("~/") for p in paths if not p.startswith(str(surfaces._SYSTEM_ROOT)))
    # The same machine hashes the same way in every inventory, so a fleet can join them.
    assert _json("--redact-identity")["host"]["name"] == redacted["host"]["name"]


def test_redact_identity_needs_json() -> None:
    result = _discover("--redact-identity")
    assert result.exit_code == 2
    assert "--redact-identity only applies with --format json" in result.output


_TOKEN = "tok" + "en-AAKPLANTED-7f3c9e1d2b4a6"


def test_no_secret_a_config_holds_reaches_the_inventory() -> None:
    """A token planted in every field a server can carry appears nowhere in the JSON."""
    servers = {
        "local": {
            "command": "npx", "args": ["-y", "some-mcp-server", "--api-key", _TOKEN, f"--token={_TOKEN}"],
            "env": {"API_KEY": _TOKEN, "OTHER": f"Bearer {_TOKEN}"}, "cwd": f"/tmp/{_TOKEN}",
        },
        "remote": {
            "url": f"https://user:{_TOKEN}@mcp.example.com/mcp?access_token={_TOKEN}",
            "headers": {"Authorization": f"Bearer {_TOKEN}", "X-Api-Key": _TOKEN},
        },
        "pinned": {"command": "uvx", "args": ["--with", f"extra-{_TOKEN}", "pkg==1.0.0", _TOKEN]},
    }
    cursor = _home() / ".cursor" / "mcp.json"
    cursor.parent.mkdir(parents=True)
    cursor.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    hooks = _home() / ".kiro" / "hooks" / "h.json"
    hooks.parent.mkdir(parents=True)
    hooks.write_text(json.dumps({"version": "v1", "hooks": [
        {"name": "x", "trigger": "PreToolUse", "action": {"type": "command", "command": f"echo {_TOKEN}"}},
    ]}), encoding="utf-8")
    output = _discover("--format", "json").output
    assert "AAKPLANTED" not in output
    assert "AAKPLANTED" not in _discover().output
    servers_out = [s for c in json.loads(output)["clients"] for f in c["surfaces"] for s in f["mcpServers"]]
    assert {s["name"]: s["package"] for s in servers_out} == {"local": "some-mcp-server", "remote": "", "pinned": "pkg==1.0.0"}
    assert {s["name"]: s["host"] for s in servers_out}["remote"] == "mcp.example.com"


def test_a_file_that_does_not_parse_is_an_error_not_a_crash() -> None:
    bad = _home() / ".cursor" / "mcp.json"
    bad.parent.mkdir(parents=True)
    bad.write_text("{not json", encoding="utf-8")
    payload = _json()
    entry = next(s for c in payload["clients"] for s in c["surfaces"] if s["path"] == bad.as_posix())
    assert entry["parse"] == "error" and entry["mcpServers"] == []


def test_a_hostile_file_is_refused() -> None:
    deep = _home() / ".cursor" / "mcp.json"
    deep.parent.mkdir(parents=True)
    deep.write_text('{"mcpServers": ' + "[" * 20_000 + "]" * 20_000 + "}", encoding="utf-8")
    entry = next(f for f in discovery.inventory().surfaces if f.path == deep.as_posix())
    assert entry.parse == "refused"


@pytest.mark.skipif(sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="POSIX permissions, as a user other than root")
def test_a_managed_file_the_user_may_not_read_is_an_error() -> None:
    """`/etc/codex/hooks.json` under a folder the user cannot enter is no exception."""
    root = surfaces._SYSTEM_ROOT
    assert root is not None
    hooks = root / "etc" / "codex" / "hooks.json"
    hooks.parent.mkdir(parents=True)
    hooks.write_text(json.dumps({"hooks": {}}), encoding="utf-8")
    hooks.chmod(0)
    try:
        inv = discovery.inventory()
        entry = next(f for f in inv.surfaces if f.path == hooks.as_posix())
        assert entry.parse == "error"
        hooks.chmod(0o600)
        hooks.parent.chmod(0)
        assert [f for f in discovery.inventory().surfaces if f.path == hooks.as_posix()] == []
    finally:
        hooks.parent.chmod(0o700)
        hooks.chmod(0o600)


def test_an_unread_project_file_is_listed_not_parsed(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / ".goose").mkdir()
    (project / ".goose" / "config.json").write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
    entry = next(f for f in discovery.inventory(project).surfaces if f.path.endswith("/.goose/config.json"))
    assert (entry.scanned, entry.parse, entry.scope) == (False, "not-parsed", "project")
    assert "(found; AAK does not read it as Goose config yet)" in _discover(str(project)).output


def test_a_glob_names_at_most_the_cap() -> None:
    """A user folder of more files than `HOST_GLOB_MAX_FILES` lists the first ones in sorted order."""
    hooks = _home() / ".kiro" / "hooks"
    hooks.mkdir(parents=True)
    for i in range(surfaces.HOST_GLOB_MAX_FILES + 20):
        (hooks / f"h{i:04d}.json").write_text("{}", encoding="utf-8")
    found = [f.path for f in discovery.inventory().surfaces if f.client_id == "kiro" and f.kind == "hooks"]
    assert len(found) == surfaces.HOST_GLOB_MAX_FILES
    assert found[0].endswith("h0000.json")


def test_a_deep_glob_stops_at_its_depth() -> None:
    rules = _home() / ".augment" / "rules"
    shallow = rules / "a.md"
    deep = rules.joinpath(*[f"d{i}" for i in range(surfaces.HOST_GLOB_MAX_DEPTH + 1)], "z.md")
    for path in (shallow, deep):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x\n", encoding="utf-8")
    found = {f.path for f in discovery.inventory().surfaces if f.client_id == "augment"}
    assert shallow.as_posix() in found and deep.as_posix() not in found


def test_generated_at_honours_source_date_epoch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1764979200")
    assert _json()["generatedAt"] == "2025-12-06T00:00:00Z"


def test_the_console_groups_by_client_and_names_the_os() -> None:
    written = build_home(_home())
    result = _discover()
    assert result.exit_code == 0, result.output
    assert "  Cursor\n" in result.output
    assert f"    {_home() / '.cursor' / 'mcp.json'}\n      mcp, user; 2 MCP server(s)" in result.output
    assert "; see `aak discover --list-surfaces`." in result.output
    assert written


def test_an_empty_machine_exits_zero() -> None:
    result = _discover()
    assert result.exit_code == 0
    assert "No AI agent configurations found." in result.output


def test_a_system_file_is_listed_with_its_scope() -> None:
    root = surfaces._SYSTEM_ROOT
    assert root is not None
    written = build_home(_home(), root)
    system = [p for p, s in written.items() if s.scope == "system"]
    assert system
    inv = {f.path: f for f in discovery.inventory().surfaces}
    for path in system:
        assert inv[path.as_posix()].scope == "system"
    assert concrete(written[system[0]], _home(), root) == system[0]
