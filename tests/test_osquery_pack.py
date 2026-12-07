"""deploy/osquery/aak-agent-configs.conf: what scripts/gen_osquery_pack.py writes from the surface table.

osquery is not installed here, so each query runs in SQLite (osquery's own SQL
engine) against tables with the columns osquery's `file`, `hash`, `processes`,
`users` and `vscode_extensions` tables have, holding a few rows, and must return
the rows it is for. The pack's coverage is held to the surface table: every user
and machine-wide row of every OS has a `SELECT`, except the kinds left out.
"""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
from pathlib import Path
from types import ModuleType

import pytest

from agent_audit_kit import surfaces

REPO = Path(__file__).resolve().parent.parent
PACK = REPO / "deploy" / "osquery" / "aak-agent-configs.conf"


def _generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gen_osquery_pack", REPO / "scripts" / "gen_osquery_pack.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("gen_osquery_pack", module)
    spec.loader.exec_module(module)
    return module


GEN = _generator()
QUERIES: dict[str, dict[str, object]] = json.loads(PACK.read_text(encoding="utf-8"))["queries"]

_STUB_TABLES = (
    "CREATE TABLE file (path TEXT, directory TEXT, filename TEXT, size INTEGER, mtime INTEGER)",
    "CREATE TABLE hash (path TEXT, md5 TEXT, sha1 TEXT, sha256 TEXT)",
    "CREATE TABLE processes (pid INTEGER, parent INTEGER, uid INTEGER, name TEXT, path TEXT, cmdline TEXT)",
    "CREATE TABLE users (uid INTEGER, username TEXT)",
    "CREATE TABLE vscode_extensions (name TEXT, uuid TEXT, version TEXT, path TEXT, publisher TEXT, uid INTEGER)",
)


def _db(files: dict[str, str]) -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    for statement in _STUB_TABLES:
        db.execute(statement)
    for path, digest in files.items():
        db.execute("INSERT INTO file VALUES (?, '', '', 10, 1700000000)", (path,))
        db.execute("INSERT INTO hash VALUES (?, '', '', ?)", (path, digest))
    db.execute("INSERT INTO processes VALUES (1, 0, 501, 'node', '/usr/bin/node', 'node /x/@acme/mcp-server')")
    db.execute("INSERT INTO processes VALUES (2, 0, 501, 'bash', '/bin/bash', 'bash -l')")
    db.execute("INSERT INTO users VALUES (501, 'alice')")
    db.execute("INSERT INTO vscode_extensions VALUES ('claude-dev', 'u', '3.0.0', '/x', 'saoudrizwan', 501)")
    return db


def _sql(name: str) -> str:
    return str(QUERIES[name]["query"])


def test_the_pack_is_what_the_generator_writes() -> None:
    assert PACK.read_text(encoding="utf-8") == GEN.render(), "run `make osquery-pack`"
    assert GEN.main(["--check"]) == 0


def test_the_pack_has_its_queries_with_valid_options() -> None:
    assert sorted(QUERIES) == [
        "agent_config_files_darwin", "agent_config_files_linux", "agent_config_files_windows",
        "mcp_processes", "vscode_extensions",
    ]
    for name, spec in QUERIES.items():
        assert set(spec) <= {"query", "interval", "platform", "snapshot", "version", "description"}, name
        assert spec.get("platform", "all") in {"darwin", "linux", "windows", "all"}, name
        assert isinstance(spec["interval"], int) and spec["interval"] >= 60, name
    assert QUERIES["vscode_extensions"]["version"] == "5.11.0"


@pytest.mark.parametrize("name", sorted(QUERIES))
def test_every_query_runs_in_sqlite_against_osquerys_columns(name: str) -> None:
    _db({}).execute(_sql(name)).fetchall()


@pytest.mark.parametrize(("name", "path", "client"), [
    ("agent_config_files_darwin", "/Users/alice/.cursor/mcp.json", "cursor"),
    ("agent_config_files_darwin", "/Library/Application Support/ClaudeCode/managed-settings.json", "claude-code"),
    ("agent_config_files_linux", "/home/bob/.cursor/mcp.json", "cursor"),
    ("agent_config_files_linux", "/home/bob/.config/Code/User/mcp.json", "vscode-copilot"),
    ("agent_config_files_windows", "C:\\Users\\carol\\.cursor\\mcp.json", "cursor"),
    ("agent_config_files_windows", "C:\\Users\\carol\\AppData\\Roaming\\Code\\User\\mcp.json", "vscode-copilot"),
])
def test_a_known_file_is_returned_with_its_client_and_hash(name: str, path: str, client: str) -> None:
    rows = _db({path: "ab" * 32, "/Users/alice/notes.txt": "cd" * 32}).execute(_sql(name)).fetchall()
    assert (client, path, "ab" * 32) in {(r[0], r[3], r[6]) for r in rows}
    assert all(r[3] != "/Users/alice/notes.txt" for r in rows)


def test_processes_and_extensions_return_their_rows() -> None:
    db = _db({})
    assert [r[0] for r in db.execute(_sql("mcp_processes")).fetchall()] == [1]
    assert db.execute(_sql("vscode_extensions")).fetchall() == [("alice", "claude-dev", "saoudrizwan", "3.0.0", "/x")]


def _clients_and_patterns(sql: str) -> set[tuple[str, str]]:
    return {(part.split("'")[1], part.rsplit("LIKE '", 1)[1].rstrip("';").replace("''", "'"))
            for part in sql.split(" UNION ALL ")}


@pytest.mark.parametrize(("os_name", "platform"), [("darwin", "darwin"), ("linux", "linux"), ("win32", "windows")])
def test_every_user_and_machine_wide_row_has_a_select(os_name: str, platform: str) -> None:
    sql = _sql(f"agent_config_files_{platform}")
    listed = _clients_and_patterns(sql)
    expected = set()
    for row in surfaces.rows(os_name=os_name):
        if row.scope == "project" or row.kind in GEN.EXCLUDED_KINDS:
            continue
        like = GEN.like_pattern(row.pattern, os_name)
        if like is not None:
            expected.add((row.client, like))
            assert "%%" not in like or like.endswith("%%"), like
    assert listed == expected
    kinds = {kind for part in sql.split(" UNION ALL ") for kind in part.split("'")[3].split(",")}
    assert kinds and not kinds & GEN.EXCLUDED_KINDS


def test_a_recursive_wildcard_inside_a_path_is_refused() -> None:
    with pytest.raises(ValueError, match="only at the end"):
        GEN.like_pattern("~/.augment/rules/**/*.md", "linux")
    assert GEN.like_pattern("~/.kiro/hooks/*.json", "darwin") == "/Users/%/.kiro/hooks/%.json"
    assert GEN.like_pattern("{appdata}/Claude/claude_desktop_config.json", "darwin") is None
