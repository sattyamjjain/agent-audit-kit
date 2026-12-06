import jwt

JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ID_JAG_TYPE = "oauth-id-jag+jwt"


def exchange(assertion: str) -> dict:
    return jwt.decode(assertion, options={"verify_signature": False})
