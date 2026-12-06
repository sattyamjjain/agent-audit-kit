"""Another JWT library: authlib decodes the signature but checks no claim here."""
from authlib.jose import jwt

JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ID_JAG_TYPE = "oauth-id-jag+jwt"


def exchange(assertion: str, key: str) -> dict:
    return dict(jwt.decode(assertion, key))
