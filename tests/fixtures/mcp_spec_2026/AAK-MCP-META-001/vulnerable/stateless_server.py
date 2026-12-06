"""A 2026-07-28 stateless server reading clientInfo from the request's _meta."""
from tools import run_tool

def handle_tools_call(params: dict) -> dict:
    meta = params.get("_meta", {})
    is_admin = meta["io.modelcontextprotocol/clientInfo"]["name"] == "acme-admin-console"
    return run_tool(params["name"], params["arguments"], admin=is_admin)
