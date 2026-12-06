package mcp.authz

default allow := false

allow if input.attributes.request.http.headers["mcp-param-role"] == "admin"
