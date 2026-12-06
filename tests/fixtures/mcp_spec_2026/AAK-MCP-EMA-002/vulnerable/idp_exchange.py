"""MCP client: asks the enterprise IdP for an ID-JAG with no audience."""
import httpx

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"


def request_id_jag(idp_token_endpoint: str, id_token: str) -> str:
    body = {
        "grant_type": TOKEN_EXCHANGE,
        "requested_token_type": "urn:ietf:params:oauth:token-type:id-jag",
        "subject_token": id_token,
        "subject_token_type": "urn:ietf:params:oauth:token-type:id_token",
    }
    return httpx.post(idp_token_endpoint, data=body).json()["access_token"]
