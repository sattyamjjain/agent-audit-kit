"""JWT and JOSE calls the CBOM inventory reads (fixture, never run)."""

import jwt
from authlib.jose import JsonWebToken
from jose import jwt as jose_jwt
from jwcrypto import jws

SIGNING_KEY = "loaded-from-a-secret-store"


def issue(claims):
    return jwt.encode(claims, SIGNING_KEY, algorithm="RS256")


def check(token, public_key):
    return jwt.decode(token, public_key, algorithms=["RS256", "ES256"])


def check_hmac(token):
    return jose_jwt.decode(token, SIGNING_KEY, algorithms=("HS256",))


AUTHLIB = JsonWebToken(["PS256", "EdDSA"])
HEADER = {"alg": "ML-DSA-65", "kid": "k1"}


def sign_jws(payload, key):
    signer = jws.JWS(payload)
    signer.add_signature(key, alg="ES384", protected={"alg": "ES384"})
    return signer.serialize()


def not_jose():
    return {"alg": "none", "algorithm": "sha256"}
