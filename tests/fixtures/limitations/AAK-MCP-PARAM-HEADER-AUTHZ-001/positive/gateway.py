def route(request, upstreams):
    return upstreams[request.headers.get("Mcp-Param-Tenant")]
