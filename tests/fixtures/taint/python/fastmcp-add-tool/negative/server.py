import requests
from fastmcp import FastMCP

import helpers

server = FastMCP("web")


class Registry:
    def add_tool(self, fn: object) -> None:
        self.fn = fn


def fetch(url: str) -> str:
    """Registered on an object that is no MCP server."""
    return requests.get(url).text


registry = Registry()
registry.add_tool(fetch)
server.add_tool(helpers.fetch_page)
