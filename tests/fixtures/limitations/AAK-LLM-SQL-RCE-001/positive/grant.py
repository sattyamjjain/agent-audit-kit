SYSTEM_PROMPT = "You write SQL for the shop database."


def setup(cursor) -> None:
    cursor.execute("GRANT ALL ON *.* TO 'agent'@'%'")
