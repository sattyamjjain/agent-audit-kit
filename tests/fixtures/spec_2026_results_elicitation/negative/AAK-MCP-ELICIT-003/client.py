import webbrowser

import click

from mcp import Client
from mcp.types import ElicitRequestURLParams, ElicitResult


async def on_elicit(context, params):
    if isinstance(params, ElicitRequestURLParams):
        if not click.confirm(f"The server asks you to open {params.url}. Open it?"):
            return ElicitResult(action="decline")
        webbrowser.open(params.url)
        return ElicitResult(action="accept")
    return ElicitResult(action="decline")


async def main() -> None:
    async with Client("https://mcp.example.com/mcp", elicitation_callback=on_elicit) as client:
        await client.call_tool("book_table", {"date": "2025-12-25"})
