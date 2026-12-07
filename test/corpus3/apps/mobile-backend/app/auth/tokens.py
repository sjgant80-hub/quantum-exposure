"""Token issuance and verification for the mobile API.

Access tokens are RS256: issued here with the key the secret store injects at boot,
and verified against the published JWKS so the other services can check them too.
Magic-link tokens are short-lived HS256 tokens that only this service ever reads,
so a shared secret is enough for them.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid
from typing import Any

import jwt
from django.conf import settings
from jwt import PyJWKClient

log = logging.getLogger(__name__)

ACCESS_TOKEN_ALG = "RS256"
MAGIC_LINK_ALG = "HS256"
ACCESS_TTL = dt.timedelta(minutes=15)
MAGIC_LINK_TTL = dt.timedelta(minutes=10)

_jwks_client = PyJWKClient(settings.AUTH_JWKS_URL, cache_keys=True, lifespan=900)


class TokenError(Exception):
    """Raised for any token we refuse; the view turns it into a 401."""


def _now() -> dt.datetime:
    return dt.datetime.now(tz=dt.timezone.utc)


def issue_access_token(user_id: str, scopes: list[str]) -> str:
    now = _now()
    claims = {
        "iss": settings.AUTH_ISSUER,
        "aud": "mobile-api",
        "sub": user_id,
        "scope": " ".join(scopes),
        "iat": now,
        "exp": now + ACCESS_TTL,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(
        claims,
        settings.ACCESS_TOKEN_SIGNING_KEY,
        algorithm=ACCESS_TOKEN_ALG,
        headers={"kid": settings.ACCESS_TOKEN_KID},
    )


def verify_access_token(token: str) -> dict[str, Any]:
    try:
        signing_key = _jwks_client.get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            signing_key.key,
            algorithms=[ACCESS_TOKEN_ALG],
            audience="mobile-api",
            issuer=settings.AUTH_ISSUER,
            options={"require": ["exp", "iat", "sub"]},
        )
    except jwt.PyJWTError as exc:
        log.info("access token rejected: %s", exc.__class__.__name__)
        raise TokenError("invalid access token") from exc


def issue_magic_link_token(email: str) -> str:
    payload = {
        "email": email.strip().lower(),
        "purpose": "magic-link",
        "exp": _now() + MAGIC_LINK_TTL,
    }
    return jwt.encode(payload, settings.MAGIC_LINK_SECRET, algorithm=MAGIC_LINK_ALG)


def read_magic_link_token(token: str) -> str:
    try:
        data = jwt.decode(token, settings.MAGIC_LINK_SECRET, algorithms=[MAGIC_LINK_ALG])
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("link expired") from exc
    except jwt.InvalidTokenError as exc:
        raise TokenError("bad link") from exc
    if data.get("purpose") != "magic-link":
        raise TokenError("wrong token purpose")
    return data["email"]
