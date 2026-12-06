"""The header is two assignments away from the lookup."""


def route(request, upstreams):
    raw = request.headers.get("Mcp-Param-Tenant")
    tenant = raw.strip()
    return upstreams[tenant]
