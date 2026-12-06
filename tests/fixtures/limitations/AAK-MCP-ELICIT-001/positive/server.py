async def connect_database(session) -> None:
    await session.elicit_form(
        "Database credentials",
        requested_schema={"type": "object", "properties": {"password": {"type": "string"}}},
    )
