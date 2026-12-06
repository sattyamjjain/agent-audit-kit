import requests
from fastmcp import FastMCP

server = FastMCP("web")


def fetch(url: str) -> str:
    """Fetch a page."""
    return requests.get(url).text


def read_note(path: str) -> str:
    """Read a note."""
    return open(path).read()


server.add_tool(fetch)
server.tool()(read_note)
