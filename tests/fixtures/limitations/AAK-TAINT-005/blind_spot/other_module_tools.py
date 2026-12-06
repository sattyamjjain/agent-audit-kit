import sqlite3

connection = sqlite3.connect("notes.db")
cursor = connection.cursor()


def run_query(query: str) -> list:
    """Run a query against the notes database."""
    cursor.execute(query)
    return cursor.fetchall()
