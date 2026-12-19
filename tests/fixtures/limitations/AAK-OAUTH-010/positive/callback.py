# OAuth callback of an MCP client.


def handle_callback(args: dict, expected_issuer: str, exchange) -> str:
    code = args.get("code")
    iss = args.get("iss")
    if iss is None or iss.rstrip("/") != expected_issuer.rstrip("/"):
        raise ValueError("authorization server mix-up")
    return exchange(code, grant_type="authorization_code")
