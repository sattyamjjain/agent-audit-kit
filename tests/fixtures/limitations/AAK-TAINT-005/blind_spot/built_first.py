import sqlite3

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")
connection = sqlite3.connect("notes.db")
cursor = connection.cursor()


@mcp.tool()
def find_note(title: str) -> list:
    """The query is built into a variable first."""
    sql = f"SELECT * FROM notes WHERE title = '{title}'"
    cursor.execute(sql)
    return cursor.fetchall()


@mcp.tool()
def find_stripped(title: str) -> list:
    """The value is changed on the way."""
    cursor.execute(f"SELECT * FROM notes WHERE title = '{title.strip()}'")
    return cursor.fetchall()


@mcp.tool()
def describe(table: str) -> list:
    """A statement the value cannot extend."""
    cursor.execute(f"PRAGMA table_info({table})")
    return cursor.fetchall()
