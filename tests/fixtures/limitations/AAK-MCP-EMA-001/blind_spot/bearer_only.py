"""Names the jwt-bearer grant and no assertion type."""
import jwt

JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"


def exchange(assertion: str) -> dict:
    return jwt.decode(assertion, options={"verify_signature": False})
