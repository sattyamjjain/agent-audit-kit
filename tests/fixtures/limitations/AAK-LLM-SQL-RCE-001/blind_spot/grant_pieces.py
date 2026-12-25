SYSTEM_PROMPT = "You write SQL for the shop database."


def setup(cursor, scope: str) -> None:
    cursor.execute("GRANT ALL " + scope + " TO 'agent'@'%'")
