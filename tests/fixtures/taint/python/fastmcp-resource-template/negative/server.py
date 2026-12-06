import pathlib

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")
PAGES = {"home": "index.md", "help": "help.md"}


@mcp.resource("notes://index")
def index() -> str:
    """The note index."""
    return open("notes/index.txt").read()


@mcp.resource("pages://{slug}")
def page(slug: str, root: str = "pages") -> str:
    """A page by slug; `root` is never in the URI, so it is the server's."""
    if slug not in PAGES:
        raise ValueError(slug)
    return pathlib.Path(root).joinpath(PAGES[slug]).read_text()
