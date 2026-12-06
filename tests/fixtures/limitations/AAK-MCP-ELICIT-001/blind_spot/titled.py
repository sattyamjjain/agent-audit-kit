# The field's name says nothing; only its title says it is a password.
async def connect_database(session) -> None:
    await session.elicit_form(
        "Database credentials",
        requested_schema={"type": "object", "properties": {"field1": {"type": "string", "title": "Password"}}},
    )
