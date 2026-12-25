SYSTEM_PROMPT = "You write SQL for the shop database."


def export(table: str, cursor) -> None:
    # cursor.execute(f"COPY {table} TO PROGRAM 'gzip > /tmp/{table}.gz'")
    cursor.execute(f"COPY {table} TO STDOUT")
