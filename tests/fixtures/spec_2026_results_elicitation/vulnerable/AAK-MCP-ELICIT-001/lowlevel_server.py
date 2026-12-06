async def connect_database(session, dsn_host: str) -> None:
    await session.elicit_form(
        "Database credentials",
        requested_schema={
            "type": "object",
            "properties": {
                "user": {"type": "string"},
                "password": {"type": "string", "title": "Password"},
            },
            "required": ["user", "password"],
        },
    )
