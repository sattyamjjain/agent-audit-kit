"""MCP authorization server: the jwt-bearer grant for ID-JAGs, unverified."""
import jwt
from app.tokens import issue_access_token

JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ID_JAG_TYPE = "oauth-id-jag+jwt"


def exchange(grant_type: str, assertion: str, idp_key: str) -> dict:
    if grant_type != JWT_BEARER:
        raise ValueError("unsupported_grant_type")
    claims = jwt.decode(assertion, idp_key, algorithms=["RS256"], options={"verify_aud": False})
    return issue_access_token(claims["sub"], claims.get("scope", ""))


def peek(assertion: str) -> dict:
    return jwt.decode(assertion, options={"verify_signature": False})
