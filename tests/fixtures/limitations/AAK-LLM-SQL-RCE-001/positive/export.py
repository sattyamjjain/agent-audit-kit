SYSTEM_PROMPT = "You write SQL for the shop database."


def export(table: str, cursor) -> None:
    # Ship the table off the host.
    cursor.execute(f"COPY {table} TO PROGRAM 'gzip > /tmp/{table}.gz'")
