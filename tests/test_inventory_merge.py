"""`aak inventory merge`: discover inventories and machine scans in, one fleet table out.

Inventories are built by hand in the discover-v2 shape (each checked against
schema/discover-v2.schema.json, so they are what `aak discover` could write), in
the discover-v1 shape releases before 0.9.0 wrote, and,
once, by the real `aak discover` and `aak scan --machine` on a home directory
made here. The merge is held to:

- the CSV header and one exact table for three machines;
- fleet-v1 JSON that validates against schema/fleet-v1.schema.json;
- one inventory per host and user, the newest; a machine-wide file once per host;
- each file's finding counts, a row for a file only the scan reported, unknown
  (never 0) counts without a scan or below its floor;
- `--redact-identity` hashing as `aak discover --redact-identity` does;
- exit 2, before anything is written, on any input of another shape;
- HTML that loads nothing and escapes everything, CSV that runs no formula.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from click.testing import CliRunner

from _cli import split_runner
from agent_audit_kit import discovery, fleet
from agent_audit_kit.cli import cli
from agent_audit_kit.commands._help import COMMAND_SECTIONS
from agent_audit_kit.commands.inventory import merge_cmd
from agent_audit_kit.output import fleet_report

REPO = Path(__file__).resolve().parent.parent
DISCOVER_SCHEMA = json.loads((REPO / "schema" / "discover-v2.schema.json").read_text(encoding="utf-8"))
DISCOVER_V1_SCHEMA = json.loads((REPO / "schema" / "discover-v1.schema.json").read_text(encoding="utf-8"))
FLEET_SCHEMA = json.loads((REPO / "schema" / "fleet-v1.schema.json").read_text(encoding="utf-8"))
EPOCH = {"SOURCE_DATE_EPOCH": "1764547200"}  # 2025-12-01T00:00:00Z


def _server(name: str, **over: Any) -> dict[str, Any]:
    return {"name": name, "transport": "stdio", "launcher": "npx", "package": f"{name}-pkg", "host": "",
            "disabled": False, **over}


def _surface(path: str, *servers: dict[str, Any], scope: str = "user", kind: str = "mcp",
             pattern: str = "~/.cursor/mcp.json") -> dict[str, Any]:
    return {"kind": kind, "kinds": [kind], "scope": scope, "pattern": pattern, "path": path, "sizeBytes": 10,
            "modified": "2025-11-30T00:00:00Z", "parse": "ok", "scanned": True, "mcpServers": list(servers),
            "hookCount": 0, "hookEvents": []}


def _inventory(host: str, user: str, *clients: dict[str, Any], os_name: str = "darwin",
               at: str = "2025-11-30T10:00:00Z", home: str = "") -> dict[str, Any]:
    home = home or (f"C:/Users/{user}" if os_name == "win32" else f"/Users/{user}")
    doc = {
        "schemaVersion": "discover-v2", "tool": {"name": "agent-audit-kit", "version": "0.9.0"},
        "generatedAt": at, "host": {"name": host, "os": os_name, "osVersion": "15.1", "arch": "arm64"},
        "user": {"name": user, "home": home}, "scope": "machine", "projectRoot": None,
        "summary": {"clients": len(clients), "surfaces": sum(len(c["surfaces"]) for c in clients),
                    "mcpServers": sum(len(s["mcpServers"]) for c in clients for s in c["surfaces"]), "hooks": 0},
        "clients": list(clients),
    }
    jsonschema.Draft202012Validator(DISCOVER_SCHEMA).validate(doc)
    return doc


def _inventory_v1(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """The same inventory as a release before 0.9.0 wrote it: discover-v1, with the
    `count` and `agents` keys 0.9.0 removed."""
    doc = {**_inventory(*args, **kwargs), "schemaVersion": "discover-v1", "count": 0, "agents": []}
    doc["tool"] = {"name": "agent-audit-kit", "version": "0.8.0"}
    jsonschema.Draft202012Validator(DISCOVER_V1_SCHEMA).validate(doc)
    return doc


def _client(client_id: str, name: str, *found: dict[str, Any]) -> dict[str, Any]:
    return {"id": client_id, "name": name, "status": "active", "surfaces": list(found)}


def _scan(*findings: tuple[str, str], complete: bool = True, floor: str = "low") -> dict[str, Any]:
    return {
        "schemaVersion": "json-v1", "tool": "AgentAuditKit", "version": "0.7.0", "scope": "machine",
        "summary": {"total": len(findings), "complete": complete, "minSeverity": floor},
        "findings": [{"ruleId": "AAK-MCP-001", "severity": sev, "filePath": path} for path, sev in findings],
    }


def _write(directory: Path, inventory: dict[str, Any], scan: dict[str, Any] | None = None) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "inventory.json").write_text(json.dumps(inventory), encoding="utf-8")
    if scan is not None:
        (directory / "scan.json").write_text(json.dumps(scan), encoding="utf-8")
    return directory


def _merge(*args: str) -> Any:
    return split_runner().invoke(merge_cmd, list(args), env=EPOCH)


def _json(*paths: Path, extra: tuple[str, ...] = ()) -> dict[str, Any]:
    result = _merge(*map(str, paths), "--format", "json", *extra)
    assert result.exit_code == 0, result.output + result.stderr
    doc = json.loads(result.output)
    jsonschema.Draft202012Validator(FLEET_SCHEMA).validate(doc)
    return doc


CURSOR = "/Users/alice/.cursor/mcp.json"


def _three_machines(tmp_path: Path) -> list[Path]:
    alice = _inventory("mac-1", "alice", _client("cursor", "Cursor", _surface(
        CURSOR, _server("fs"), _server("remote", transport="http", launcher="", package="", host="mcp.example.com"),
    )))
    bob = _inventory("mac-2", "bob", _client("claude-code", "Claude Code", _surface(
        "/Users/bob/.claude/settings.json", kind="hooks", pattern="~/.claude/settings.json")))
    carol = _inventory("win-1", "carol", _client("vscode", "VS Code", _surface(
        "C:/Users/carol/AppData/Roaming/Code/User/mcp.json", _server("gh", disabled=True))), os_name="win32")
    return [
        _write(tmp_path / "a", alice, _scan((CURSOR, "critical"), (CURSOR, "high"), (CURSOR, "info"))),
        _write(tmp_path / "b", bob),
        _write(tmp_path / "c", carol, _scan()),
    ]


def test_three_inventories_merge_into_the_expected_csv(tmp_path: Path) -> None:
    result = _merge(*map(str, _three_machines(tmp_path)), "--format", "csv")
    assert result.exit_code == 0, result.output + result.stderr
    assert result.output == (
        "host,os,user,client,client_name,scope,kind,path,parse,server,transport,launcher,package,remote_host,"
        "disabled,scan,critical,high,medium,low,inventory_at\n"
        "mac-1,darwin,alice,cursor,Cursor,user,mcp,/Users/alice/.cursor/mcp.json,ok,fs,stdio,npx,fs-pkg,,false,"
        "complete,1,1,0,0,2025-11-30T10:00:00Z\n"
        "mac-1,darwin,alice,cursor,Cursor,user,mcp,/Users/alice/.cursor/mcp.json,ok,remote,http,,,mcp.example.com,"
        "false,complete,1,1,0,0,2025-11-30T10:00:00Z\n"
        "mac-2,darwin,bob,claude-code,Claude Code,user,hooks,/Users/bob/.claude/settings.json,ok,,,,,,,none,,,,,"
        "2025-11-30T10:00:00Z\n"
        "win-1,win32,carol,vscode,VS Code,user,mcp,C:/Users/carol/AppData/Roaming/Code/User/mcp.json,ok,gh,stdio,"
        "npx,gh-pkg,,true,complete,0,0,0,0,2025-11-30T10:00:00Z\n"
    )


def test_the_csv_columns_are_only_ever_appended() -> None:
    assert [name for name, _key in fleet_report.COLUMNS][:21] == [
        "host", "os", "user", "client", "client_name", "scope", "kind", "path", "parse", "server", "transport",
        "launcher", "package", "remote_host", "disabled", "scan", "critical", "high", "medium", "low",
        "inventory_at",
    ]
    assert {key for _name, key in fleet_report.COLUMNS} == set(FLEET_SCHEMA["$defs"]["row"]["required"])


def test_the_json_is_fleet_v1_with_a_summary_and_hosts(tmp_path: Path) -> None:
    doc = _json(*_three_machines(tmp_path))
    assert doc["schemaVersion"] == "fleet-v1" and doc["generatedAt"] == "2025-12-01T00:00:00Z"
    assert doc["summary"] == {
        "hosts": 3, "inventories": 3, "duplicatesDropped": 0, "scanned": 2, "incompleteScans": 0, "rows": 4,
        "servers": 3, "critical": 1, "high": 1, "medium": 0, "low": 0,
    }
    assert [(h["name"], h["scan"], h["servers"], h["critical"]) for h in doc["hosts"]] == [
        ("mac-1", "complete", 2, 1), ("mac-2", "none", 0, 0), ("win-1", "complete", 1, 0),
    ]


def test_the_newest_inventory_per_host_and_user_is_kept(tmp_path: Path) -> None:
    older = _inventory("mac-1", "alice", _client("cursor", "Cursor", _surface(CURSOR, _server("old"))),
                       at="2025-11-01T00:00:00Z")
    newer = _inventory("mac-1", "alice", _client("cursor", "Cursor", _surface(CURSOR, _server("new"))),
                       at="2025-11-02T00:00:00Z")
    tie = _inventory("mac-1", "alice", _client("cursor", "Cursor", _surface(CURSOR, _server("tie"))),
                     at="2025-11-02T00:00:00Z")
    paths = [_write(tmp_path / n, d) for n, d in (("new", newer), ("old", older))]
    doc = _json(*paths)
    assert [r["server"] for r in doc["rows"]] == ["new"]
    assert doc["summary"]["duplicatesDropped"] == 1
    doc = _json(*paths, _write(tmp_path / "tie", tie))
    assert [r["server"] for r in doc["rows"]] == ["tie"], "a later input wins a tie"


def test_a_machine_wide_file_is_listed_once_per_host_with_no_user(tmp_path: Path) -> None:
    managed = "/Library/Application Support/ClaudeCode/managed-mcp.json"
    system = _surface(managed, _server("corp"), scope="system", pattern="{claude_managed}/managed-mcp.json")
    finding = _scan((managed, "high"))
    paths = [
        _write(tmp_path / user, _inventory("mac-1", user, _client("claude-code", "Claude Code", system)), finding)
        for user in ("alice", "bob")
    ]
    paths.append(_write(tmp_path / "other-host",
                        _inventory("mac-2", "alice", _client("claude-code", "Claude Code", system)), finding))
    doc = _json(*paths)
    assert [(r["host"], r["user"], r["server"], r["high"]) for r in doc["rows"]] == [
        ("mac-1", "", "corp", 1), ("mac-2", "", "corp", 1),
    ]
    assert doc["summary"]["high"] == 2, "counted once per host"
    assert doc["hosts"][0]["users"] == ["alice", "bob"]


def test_each_finding_is_counted_once_in_a_row_even_where_no_client_names_its_file(tmp_path: Path) -> None:
    cache = "/Users/alice/.npm/_npx/abc/package.json"
    inv = _inventory("mac-1", "alice", _client("cursor", "Cursor", _surface(CURSOR, _server("a"), _server("b"))))
    scan = _scan((CURSOR, "critical"), (CURSOR, "medium"), (cache, "critical"), ("/opt/tool/mcp.json", "low"))
    doc = _json(_write(tmp_path / "m", inv, scan))
    rows = [(r["client"], r["user"], r["path"], r["server"], r["critical"], r["medium"], r["low"]) for r in doc["rows"]]
    assert rows == [
        ("", "", "/opt/tool/mcp.json", "", 0, 0, 1),
        ("", "alice", cache, "", 1, 0, 0),
        ("cursor", "alice", CURSOR, "a", 1, 1, 0),
        ("cursor", "alice", CURSOR, "b", 1, 1, 0),
    ]
    assert (doc["summary"]["critical"], doc["summary"]["medium"], doc["summary"]["low"]) == (2, 1, 1)


def test_counts_are_unknown_without_a_scan_or_below_its_floor(tmp_path: Path) -> None:
    inv = _inventory("mac-1", "alice", _client("cursor", "Cursor", _surface(CURSOR, _server("a"))))
    doc = _json(_write(tmp_path / "floor", inv, _scan((CURSOR, "high"), floor="high")))
    row = doc["rows"][0]
    assert (row["critical"], row["high"], row["medium"], row["low"]) == (0, 1, None, None)
    doc = _json(_write(tmp_path / "none", inv))
    assert {doc["rows"][0][s] for s in fleet.SEVERITIES} == {None}


def test_an_incomplete_scan_is_marked_on_the_row_the_host_and_the_summary(tmp_path: Path) -> None:
    inv = _inventory("mac-1", "alice", _client("cursor", "Cursor", _surface(CURSOR, _server("a"))))
    other = _inventory("mac-1", "bob", _client("cursor", "Cursor", _surface("/Users/bob/.cursor/mcp.json")))
    doc = _json(_write(tmp_path / "a", inv, _scan(complete=False)), _write(tmp_path / "b", other))
    assert doc["rows"][0]["scan"] == "incomplete" and doc["hosts"][0]["scan"] == "incomplete"
    assert doc["summary"]["incompleteScans"] == 1
    doc = _json(_write(tmp_path / "c", inv, _scan()), tmp_path / "b")
    assert doc["hosts"][0]["scan"] == "partial"


def test_windows_paths_match_the_scan_in_any_case(tmp_path: Path) -> None:
    path = "C:/Users/carol/.cursor/mcp.json"
    inv = _inventory("win-1", "carol", _client("cursor", "Cursor", _surface(path, _server("a"))), os_name="win32")
    doc = _json(_write(tmp_path / "w", inv, _scan(("c:/users/CAROL/.cursor/mcp.json", "critical"))))
    assert [(r["path"], r["critical"]) for r in doc["rows"]] == [(path, 1)]


def test_redact_identity_hashes_names_and_paths_as_discover_does(tmp_path: Path) -> None:
    inv = _inventory("mac-1", "alice", _client("cursor", "Cursor", _surface(CURSOR, _server("a"))))
    already = _inventory("sha256:0123456789ab", "sha256:ba9876543210",
                         _client("cursor", "Cursor", _surface("~/.cursor/mcp.json")), home="~")
    (tmp_path / "b.json").write_text(json.dumps(already), encoding="utf-8")
    doc = _json(_write(tmp_path / "a", inv, _scan((CURSOR, "low"))), tmp_path / "b.json", extra=("--redact-identity",))
    assert doc["redacted"] is True
    hashed = [(r["host"], r["user"], r["path"]) for r in doc["rows"]]
    assert hashed == sorted([
        (discovery._redacted_name("mac-1"), discovery._redacted_name("alice"), "~/.cursor/mcp.json"),
        ("sha256:0123456789ab", "sha256:ba9876543210", "~/.cursor/mcp.json"),
    ])
    assert "alice" not in json.dumps(doc) and "mac-1" not in json.dumps(doc)


def test_an_inventory_redacted_on_the_machine_is_refused_beside_its_scan(tmp_path: Path) -> None:
    inv = _inventory("sha256:0123456789ab", "sha256:ba9876543210",
                     _client("cursor", "Cursor", _surface("~/.cursor/mcp.json")), home="~")
    result = _merge(str(_write(tmp_path / "r", inv, _scan())))
    assert result.exit_code == 2
    assert "--redact-identity" in result.stderr and "inventory.json" in result.stderr


def _bad_inventories() -> dict[str, tuple[Any, str]]:
    good = _inventory("mac-1", "alice", _client("cursor", "Cursor", _surface(CURSOR, _server("a"))))

    def changed(path: list[Any], value: Any) -> dict[str, Any]:
        doc = json.loads(json.dumps(good))
        target = doc
        for key in path[:-1]:
            target = target[key]
        if value is KeyError:
            del target[path[-1]]
        else:
            target[path[-1]] = value
        return doc

    surface = ["clients", 0, "surfaces", 0]
    return {
        "schema-version": (changed(["schemaVersion"], "discover-v3"), "schemaVersion"),
        "missing-host": (changed(["host"], KeyError), ".host"),
        "bad-os": (changed(["host", "os"], "plan9"), "host.os"),
        "bool-size": (changed([*surface, "sizeBytes"], True), "surfaces[0].sizeBytes"),
        "bad-scope": (changed([*surface, "scope"], "global"), "surfaces[0].scope"),
        "server-name": (changed([*surface, "mcpServers", 0, "name"], KeyError), "mcpServers[0].name"),
        "clients-object": (changed(["clients"], {}), ".clients"),
        "not-an-object": ([1, 2], "not an object"),
    }


@pytest.mark.parametrize("case", sorted(_bad_inventories()))
def test_a_malformed_inventory_stops_the_merge_before_anything_is_written(tmp_path: Path, case: str) -> None:
    doc, key = _bad_inventories()[case]
    good = _write(tmp_path / "good", _inventory("mac-2", "bob"))
    bad = _write(tmp_path / "bad", doc)
    out = tmp_path / "fleet.csv"
    result = _merge(str(good), str(bad), "-o", str(out))
    assert result.exit_code == 2, result.output
    assert key in result.stderr and str(bad / "inventory.json") in result.stderr
    assert not out.exists()


@pytest.mark.parametrize(("scan", "message"), [
    ({**_scan(), "scope": None}, "a project scan"),
    ({**_scan(), "schemaVersion": "compact-v1"}, "json-v1"),
    ({**_scan(), "findings": [{"severity": "high"}]}, "findings[0]"),
    ({**_scan(), "summary": {"complete": "yes"}}, "summary.complete"),
])
def test_a_scan_report_of_another_shape_stops_the_merge(tmp_path: Path, scan: dict[str, Any], message: str) -> None:
    result = _merge(str(_write(tmp_path / "m", _inventory("mac-1", "alice"), scan)))
    assert result.exit_code == 2 and message in result.stderr and "scan.json" in result.stderr


def test_unreadable_inputs_stop_the_merge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "empty").mkdir()
    result = _merge(str(tmp_path / "empty"))
    assert result.exit_code == 2 and "holds no inventory.json" in result.stderr
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    result = _merge(str(tmp_path / "broken.json"))
    assert result.exit_code == 2 and "not JSON" in result.stderr
    big = _write(tmp_path / "big", _inventory("mac-1", "alice"))
    monkeypatch.setattr(fleet, "INPUT_MAX_BYTES", 100)
    result = _merge(str(big))
    assert result.exit_code == 2 and "cannot be read" in result.stderr


def test_the_format_comes_from_the_output_name(tmp_path: Path) -> None:
    machine = _write(tmp_path / "m", _inventory("mac-1", "alice"))
    for name, start in (("f.csv", "host,os,"), ("f.json", "{"), ("f.HTML", "<!DOCTYPE html>")):
        result = _merge(str(machine), "-o", str(tmp_path / name))
        assert result.exit_code == 0, result.stderr
        assert (tmp_path / name).read_text(encoding="utf-8").startswith(start)
    result = _merge(str(machine), "-o", str(tmp_path / "f.txt"))
    assert result.exit_code == 2 and "--format" in result.stderr
    result = _merge(str(machine), "-o", str(tmp_path / "f.txt"), "--format", "csv")
    assert result.exit_code == 0 and (tmp_path / "f.txt").read_text(encoding="utf-8").startswith("host,")


def test_the_html_loads_nothing_and_escapes_every_value(tmp_path: Path) -> None:
    hostile = '<img src=x onerror="alert(1)">'
    inv = _inventory(hostile, "alice", _client("cursor", "Cursor", _surface(CURSOR, _server(hostile))))
    page = _merge(str(_write(tmp_path / "m", inv)), "--format", "html").output
    assert page.startswith("<!DOCTYPE html>") and 'http-equiv="Content-Security-Policy"' in page
    assert "<script" not in page.lower() and "<img" not in page and "&lt;img src=x" in page
    assert " src=" not in page.replace("&lt;img src=", "")
    assert page.count("<caption") == 2 and '<th scope="col">MCP server</th>' in page
    assert "not scanned" in page and 'href="#main"' in page


def test_the_html_wraps_long_names_and_names_each_region_by_its_caption(tmp_path: Path) -> None:
    fqdn = ".".join(["n" * 49] * 3 + ["n" * 50])
    path = "/Users/alice/" + "d" * 170 + "/mcp.json"
    assert len(fqdn) == 200 and len(path) >= 190
    inv = _inventory(fqdn, "alice", _client("cursor", "Cursor", _surface(path, _server("a")),
                                            _surface("/Users/alice/.claude/settings.json", kind="hooks")))
    page = _merge(str(_write(tmp_path / "m", inv)), "--format", "html").output
    assert f'<th scope="row"><code>{fqdn}</code></th>' in page and f"<td><code>{path}</code></td>" in page
    assert "td code, th code," in page, "the shared rule lets a long name in either cell wrap"
    for table, caption in (("hosts-table", "1 host and their findings"),
                           ("rows-table", "Agent configs and MCP servers, 2 rows")):
        assert f'aria-labelledby="{table}-caption"' in page
        assert f'<caption id="{table}-caption">{caption}</caption>' in page
    assert '<time datetime="2025-12-01T00:00:00Z">2025-12-01 00:00 UTC</time>' in page
    assert "<td>macOS 15.1</td>" in page
    assert "<td><code>stdio</code>" not in page and "<td>stdio <code>npx</code> <code>a-pkg</code></td>" in page
    assert "<td>none</td><td>none</td><td>none</td>" in page, "server and launch on the row for a file"


def test_the_csv_runs_no_formula(tmp_path: Path) -> None:
    inv = _inventory("mac-1", "alice", _client("cursor", "Cursor", _surface(CURSOR, _server('=HYPERLINK("x")'))))
    rows = list(csv.reader(io.StringIO(_merge(str(_write(tmp_path / "m", inv)), "--format", "csv").output)))
    assert rows[1][9] == "'=HYPERLINK(\"x\")"


@pytest.mark.parametrize("schema", [DISCOVER_SCHEMA, DISCOVER_V1_SCHEMA], ids=["discover-v2", "discover-v1"])
def test_the_keys_checked_are_the_ones_each_discover_schema_requires(schema: dict[str, Any]) -> None:
    defs = schema["$defs"]
    removed = {"count", "agents"}   # discover-v1 only; the merge never read them
    # projectRoot may be null, so it is checked on its own rather than through `_REQUIRED`.
    assert set(fleet._REQUIRED["inventory"]) | {"projectRoot"} == set(schema["required"]) - removed
    assert set(fleet._REQUIRED["host"]) == set(schema["properties"]["host"]["required"])
    assert set(fleet._REQUIRED["user"]) == set(schema["properties"]["user"]["required"])
    for kind in ("client", "surface", "server"):
        assert set(fleet._REQUIRED[kind]) == set(defs[kind]["required"]), kind


def test_the_two_discover_schemas_differ_only_in_the_removed_keys() -> None:
    v1, v2 = json.loads(json.dumps(DISCOVER_V1_SCHEMA)), json.loads(json.dumps(DISCOVER_SCHEMA))
    assert set(v1["properties"]) - set(v2["properties"]) == {"count", "agents"}
    assert set(v1["required"]) - set(v2["required"]) == {"count", "agents"}
    assert (v1["properties"]["schemaVersion"]["const"], v2["properties"]["schemaVersion"]["const"]) == (
        "discover-v1", "discover-v2")
    for doc in (v1, v2):
        for key in ("$id", "title", "description", "count", "agents"):
            doc.pop(key, None)
            doc["properties"].pop(key, None)
        doc["required"] = sorted(set(doc["required"]) - {"count", "agents"})
        doc["properties"].pop("schemaVersion")
    assert v1 == v2
    assert discovery.INVENTORY_SCHEMAS == ("discover-v2", "discover-v1")


def test_a_discover_v1_inventory_from_an_older_release_still_merges(tmp_path: Path) -> None:
    """A fleet runs mixed releases: an inventory written before 0.9.0, with the
    `count` and `agents` keys, merges beside a discover-v2 one into the same rows."""
    old = _inventory_v1("mac-1", "alice", _client("cursor", "Cursor", _surface(CURSOR, _server("fs"))))
    new = _inventory("mac-2", "bob", _client("cursor", "Cursor", _surface(
        "/Users/bob/.cursor/mcp.json", _server("fs"))))
    doc = _json(_write(tmp_path / "old", old), _write(tmp_path / "new", new))
    assert sorted((r["host"], r["server"]) for r in doc["rows"]) == [("mac-1", "fs"), ("mac-2", "fs")]


def test_real_discover_and_machine_scan_output_merges(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {
        "remote": {"url": "http://mcp.example.com/mcp"}, "fs": {"command": "npx", "args": ["-y", "pkg"]},
    }}), encoding="utf-8")
    env = {"HOME": str(home), "USERPROFILE": str(home), **EPOCH}
    runner = CliRunner()
    discovered = runner.invoke(cli, ["discover", "--format", "json"], env=env)
    scanned = runner.invoke(cli, ["scan", "--machine", "--format", "json", "--fail-on", "none"], env=env)
    assert discovered.exit_code == 0 and scanned.exit_code == 0, discovered.output + scanned.output
    machine = tmp_path / "machine"
    machine.mkdir()
    (machine / "inventory.json").write_text(discovered.output, encoding="utf-8")
    (machine / "scan.json").write_text(scanned.output, encoding="utf-8")
    doc = _json(machine)
    cursor = [r for r in doc["rows"] if r["client"] == "cursor"]
    assert sorted(r["server"] for r in cursor) == ["fs", "remote"]
    assert all(r["critical"] and r["critical"] >= 1 for r in cursor), "the cleartext remote server is CRITICAL"
    assert doc["summary"]["critical"] == json.loads(scanned.output)["summary"]["critical"]


def test_inventory_is_one_command_in_the_org_and_fleet_section() -> None:
    assert dict(COMMAND_SECTIONS)["Org and fleet"][-1] == "inventory"
    assert sorted(cli.commands["inventory"].commands) == ["merge"]  # type: ignore[attr-defined]
    result = CliRunner().invoke(cli, ["--help"])
    assert "Org and fleet:" in result.output
