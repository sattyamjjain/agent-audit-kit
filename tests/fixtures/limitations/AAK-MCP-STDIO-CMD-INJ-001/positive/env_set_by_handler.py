import os

from mcp import StdioServerParameters


def store(body):
    os.environ["MCP_SERVER_CMD"] = body["cmd"]


def launch():
    return StdioServerParameters(command=os.environ["MCP_SERVER_CMD"], args=[])
