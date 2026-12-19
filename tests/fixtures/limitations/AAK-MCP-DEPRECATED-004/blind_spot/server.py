import argparse

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("orders")

if __name__ == "__main__":
    # The transport comes from the command line (`--transport sse`), which the rule does not read.
    parser = argparse.ArgumentParser()
    parser.add_argument("--transport", default="stdio")
    mcp.run(transport=parser.parse_args().transport)
