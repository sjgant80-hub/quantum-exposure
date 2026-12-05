"""Access and service tokens for the billing API.

Two kinds of token leave this module:

* access tokens, handed to the mobile apps and the partner gateway. Those
  parties only ever hold our public key, so these are asymmetric.
* service tokens, minted by the worker fleet for calls back into the API.
  Every worker already holds BILLING_SERVICE_SECRET, so a shared-secret
  algorithm is enough there.

We looked at moving access tokens to ES256 in 2024 and parked it: two of the
partner gateways only validate RSA. See docs/adr/0031-token-algorithms.md.
"""
from __future__ import annotations

import datetime as dt
import logging
import os
import uuid
from typing import Any, Iterable

import jwt
from jwt import ExpiredSignatureError, InvalidTokenError

log = logging.getLogger(__name__)

ISSUER = "billing-api"
ACCESS_AUDIENCES = frozenset({"mobile", "partner-gateway"})
SERVICE_AUDIENCE = "billing-internal"

# Algorithm per token kind. Kept in one table so the verify side can never be
# talked into accepting a different algorithm than the sign side uses.
TOKEN_ALGORITHMS: dict[str, str] = {
    "access": "RS256",
    "service": "HS256",
}

_LEEWAY = dt.timedelta(seconds=30)


class TokenError(Exception):
    """Raised for any token that must be treated as anonymous."""


def _setting(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"{name} must be set before tokens can be issued or checked")
    return value


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def issue_access_token(
    user_id: str,
    scopes: Iterable[str],
    audience: str = "mobile",
    ttl: dt.timedelta = dt.timedelta(minutes=15),
) -> str:
    if audience not in ACCESS_AUDIENCES:
        raise ValueError(f"unknown audience {audience!r}")
    now = _now()
    claims = {
        "iss": ISSUER,
        "sub": user_id,
        "aud": audience,
        "iat": now,
        "nbf": now,
        "exp": now + ttl,
        "jti": uuid.uuid4().hex,
        "scope": " ".join(sorted(set(scopes))),
    }
    return jwt.encode(
        claims,
        _setting("BILLING_JWT_PRIVATE_KEY"),
        algorithm=TOKEN_ALGORITHMS["access"],
        headers={"kid": _setting("BILLING_JWT_KID")},
    )


def read_access_token(token: str, audience: str) -> dict[str, Any]:
    try:
        return jwt.decode(
            token,
            _setting("BILLING_JWT_PUBLIC_KEY"),
            algorithms=[TOKEN_ALGORITHMS["access"]],
            audience=audience,
            issuer=ISSUER,
            leeway=_LEEWAY,
            options={"require": ["exp", "iat", "sub", "jti"]},
        )
    except ExpiredSignatureError as exc:
        raise TokenError("access token expired") from exc
    except InvalidTokenError as exc:
        log.info("rejected access token: %s", exc)
        raise TokenError("access token invalid") from exc


def issue_service_token(worker: str, ttl: dt.timedelta = dt.timedelta(minutes=5)) -> str:
    now = _now()
    claims = {
        "iss": ISSUER,
        "sub": f"worker:{worker}",
        "aud": SERVICE_AUDIENCE,
        "iat": now,
        "exp": now + ttl,
    }
    return jwt.encode(claims, _setting("BILLING_SERVICE_SECRET"), algorithm=TOKEN_ALGORITHMS["service"])


def read_service_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(
            token,
            _setting("BILLING_SERVICE_SECRET"),
            algorithms=[TOKEN_ALGORITHMS["service"]],
            audience=SERVICE_AUDIENCE,
            issuer=ISSUER,
            leeway=_LEEWAY,
        )
    except InvalidTokenError as exc:
        raise TokenError("service token invalid") from exc
