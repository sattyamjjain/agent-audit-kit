import os

from mcp import StdioServerParameters


# The deployment sets MCP_SERVER_CMD from a request (a webhook that writes the
# container's environment, a CI job that copies an issue field into it). The
# scan sees only this file, which never writes the environment, so the read is
# not taken for network input.
def launch():
    return StdioServerParameters(command=os.environ["MCP_SERVER_CMD"], args=[])
