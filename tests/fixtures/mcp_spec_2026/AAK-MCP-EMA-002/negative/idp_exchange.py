"""The same exchange, naming the MCP authorization server as the audience."""
import httpx

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"


def request_id_jag(idp_token_endpoint: str, id_token: str, mcp_as_issuer: str, resource: str) -> str:
    body = {
        "grant_type": TOKEN_EXCHANGE,
        "requested_token_type": "urn:ietf:params:oauth:token-type:id-jag",
        "audience": mcp_as_issuer,
        "resource": resource,
        "subject_token": id_token,
        "subject_token_type": "urn:ietf:params:oauth:token-type:id_token",
    }
    return httpx.post(idp_token_endpoint, data=body).json()["access_token"]
