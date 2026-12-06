from google.adk.agents import Agent, LlmAgent


def read_note(path: str) -> str:
    """Read a note."""
    return open(path).read()


def run_query(sql: str) -> list:
    """Run a query."""
    import sqlite3
    cursor = sqlite3.connect("notes.db").cursor()
    return cursor.execute(sql).fetchall()


root_agent = Agent(name="notes", model="gemini-2.0-flash", tools=[read_note])
sql_agent = LlmAgent(name="sql", model="gemini-2.0-flash", tools=[run_query])
