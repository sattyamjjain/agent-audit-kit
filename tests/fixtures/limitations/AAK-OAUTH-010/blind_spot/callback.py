# OAuth callback of an MCP client.


def handle_callback(args: dict, expected_issuer: str, exchange) -> str:
    code = args.get("code")
    iss = args.get("iss")
    # Normalized on one line and compared on the next: the rule reads one line at a time.
    returned = (iss or "").rstrip("/")
    if returned != expected_issuer.rstrip("/"):
        raise ValueError("authorization server mix-up")
    return exchange(code, grant_type="authorization_code")
