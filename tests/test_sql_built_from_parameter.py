"""AAK-TAINT-005 on SQL a Python tool builds from its caller's text (`_py_sql_format`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners.taint_analysis import scan

_HEAD = """from typing import Annotated, Any
import re
import sqlite3
from fastmcp import FastMCP
from sqlalchemy import text

mcp = FastMCP("demo")
conn = sqlite3.connect("a.db")

"""


def _hits(root: Path, body: str, signature: str = "name: str", head: str = "") -> list[Finding]:
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    (root / "server.py").write_text(
        f"{_HEAD}{head}@mcp.tool()\ndef find({signature}):\n    cur = conn.cursor()\n{lines}    return cur.fetchall()\n",
        encoding="utf-8",
    )
    return [f for f in scan(root)[0] if f.rule_id == "AAK-TAINT-005"]


@pytest.mark.parametrize("call", [
    """cur.execute(f"SELECT * FROM users WHERE name = '{name}'")""",
    """cur.execute("SELECT * FROM users WHERE name = '" + name + "'")""",
    """cur.execute("SELECT * FROM users WHERE name = '%s'" % name)""",
    """cur.execute("SELECT * FROM users WHERE name = '%s' AND a = %d" % (name, 3))""",
    """cur.execute("SELECT * FROM users WHERE name = '{}'".format(name))""",
    """cur.execute("SELECT * FROM users WHERE name = '{n}'".format(n=name))""",
    """conn.execute(f"DELETE FROM users WHERE name = '{name}'")""",
    """conn.execute(text(f"UPDATE users SET a = 1 WHERE name = '{name}'"))""",
    """cur.executescript(f"INSERT INTO users VALUES ('{name}')")""",
    '''cur.execute(f"""
        SELECT * FROM {name}""")''',
    """cur.execute(f"WITH t AS (SELECT 1) SELECT * FROM t ORDER BY {name}")""",
])
def test_a_built_query_is_reported_once(tmp_path: Path, call: str) -> None:
    (hit,) = _hits(tmp_path, call)
    assert hit.evidence == "Function 'find': parameter 'name' is built into the SQL statement it runs"
    assert hit.severity is Severity.MEDIUM


def test_the_callers_whole_query_stays_high(tmp_path: Path) -> None:
    (hit,) = _hits(tmp_path, "cursor = cur\ncursor.execute(name)")
    assert hit.severity is Severity.HIGH


@pytest.mark.parametrize("signature", ["name", "name: str | None = None", 'name: "str"', "name: Annotated[str, 'x']", "name: Any"])
def test_a_text_or_untyped_parameter_counts(tmp_path: Path, signature: str) -> None:
    assert len(_hits(tmp_path, """cur.execute(f"SELECT * FROM t WHERE a = '{name}'")""", signature)) == 1


@pytest.mark.parametrize("signature", ["name: int", "name: float = 1.0", "name: bool", "name: Kind"])
def test_a_typed_parameter_is_quiet(tmp_path: Path, signature: str) -> None:
    assert _hits(tmp_path, """cur.execute(f"SELECT * FROM t LIMIT {name}")""", signature) == []


@pytest.mark.parametrize("body", [
    """cur.execute("SELECT * FROM users WHERE name = ?", (name,))""",                 # bound
    """cur.execute("SELECT * FROM users WHERE name = %s", (name,))""",
    """cur.execute(f"PRAGMA table_info({name})")""",                                  # cannot be extended
    """cur.execute(f"DESCRIBE {name}")""",
    """cur.execute(f"SELECT * FROM users LIMIT {name:d}")""",                         # a number
    """cur.execute("SELECT * FROM users LIMIT %d" % name)""",
    """cur.execute(f"SELECT * FROM {TABLE} WHERE name = ?", (name,))""",              # another value
    """sql = f"SELECT * FROM users WHERE name = '{name}'"\ncur.execute(sql)""",       # built first
    """cur.execute(f"SELECT * FROM users WHERE name = '{name.strip()}'")""",          # changed on the way
    """runner.execute(f"select-user {name}")""",                                      # not a statement
])
def test_other_queries_are_quiet(tmp_path: Path, body: str) -> None:
    assert _hits(tmp_path, body) == []


@pytest.mark.parametrize("check", [
    "if name not in ALLOWED: raise ValueError(name)",
    "if name.lower() in ALLOWED: pass",
    "if not name.isidentifier(): raise ValueError(name)",
    "if not re.fullmatch(r'\\w+', name): raise ValueError(name)",
    "validate_table(name)",
    "sanitize(value=name)",
    "int(name)",
    "name = clean(name)",
    "require_existing_table(conn, name)",
    "cur.execute('SELECT 1 FROM sqlite_master WHERE name = ?', (name,))",
    "cur.execute('SELECT 1 FROM sqlite_master WHERE name = ?', [name])",
])
def test_a_checked_or_rebound_parameter_is_quiet(tmp_path: Path, check: str) -> None:
    call = """cur.execute(f"SELECT * FROM {name}")"""
    assert _hits(tmp_path, f"{check}\n{call}") == []
    assert len(_hits(tmp_path, f"log(name)\n{call}")) == 1


@pytest.mark.parametrize("query,reported", [
    ("""f"SELECT * FROM t WHERE a = '{arguments['a']}'\"""", True),
    ("""f"SELECT * FROM t WHERE a = '{arguments.get('a')}'\"""", True),
    ("""f"SELECT * FROM t LIMIT {arguments['n']}\"""", False),
    ("""f"SELECT * FROM t WHERE a = '{name}'\"""", False),
])
def test_a_call_tool_handlers_items_count_inside_quotes(tmp_path: Path, query: str, reported: bool) -> None:
    (tmp_path / "server.py").write_text(
        "from mcp.server.lowlevel import Server\nserver = Server('demo')\n\n@server.call_tool()\n"
        f"async def handle(name: str, arguments: dict):\n    conn.execute({query})\n",
        encoding="utf-8",
    )
    assert bool([f for f in scan(tmp_path)[0] if f.rule_id == "AAK-TAINT-005"]) is reported


def test_the_same_call_outside_a_tool_is_quiet(tmp_path: Path) -> None:
    (tmp_path / "db.py").write_text(
        "def find(cur, name):\n    cur.execute(f\"SELECT * FROM t WHERE a = '{name}'\")\n", encoding="utf-8",
    )
    assert scan(tmp_path)[0] == []


def test_a_call_both_arms_could_report_is_reported_once(tmp_path: Path) -> None:
    (hit,) = _hits(tmp_path, """cursor.execute(f"SELECT * FROM t WHERE a = '{name}'", params=name)""")
    assert hit.line_number
