import os

import jwt as pyjwt
from jwt import PyJWKClient

_jwks = PyJWKClient("https://idp.example.com/oauth2/v1/keys")


def verify_partner(token: str) -> dict:
    key = _jwks.get_signing_key_from_jwt(token).key
    return pyjwt.decode(token, key, algorithms=["ES256", "RS256"], audience="partner-api")


def mint_internal(sub: str) -> str:
    return pyjwt.encode(
        {"sub": sub, "aud": "internal"},
        os.environ["INTERNAL_JWT_SECRET"],
        algorithm="HS256",
    )
