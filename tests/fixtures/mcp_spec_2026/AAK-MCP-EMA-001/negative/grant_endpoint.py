"""The same grant, verified: signature, audience and issuer."""
import jwt
from app.tokens import issue_access_token

JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ID_JAG_TYPE = "oauth-id-jag+jwt"
ISSUER = "https://mcp-auth.example.com"


def exchange(grant_type: str, assertion: str, idp_key: str) -> dict:
    if grant_type != JWT_BEARER:
        raise ValueError("unsupported_grant_type")
    claims = jwt.decode(assertion, idp_key, algorithms=["RS256"], audience=ISSUER,
                        issuer="https://idp.example.com")
    return issue_access_token(claims["sub"], claims.get("scope", ""))
