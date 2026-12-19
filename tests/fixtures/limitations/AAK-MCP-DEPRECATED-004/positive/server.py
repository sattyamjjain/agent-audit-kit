from mcp.server.fastmcp import FastMCP

mcp = FastMCP("orders")

if __name__ == "__main__":
    mcp.run(transport="sse")
