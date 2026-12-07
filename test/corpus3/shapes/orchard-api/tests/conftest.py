"""Shared pytest fixtures for orchard-api.

Tokens are minted here with a throwaway key generated once per test session, and the
app is pointed at the matching public key through its normal settings, so the auth
middleware under test is exactly the one that runs in production.
"""
from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Callable, Iterator

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from orchard.app import create_app
from orchard.settings import Settings

ISSUER = "https://auth.orchard.example.test"
AUDIENCE = "orchard-api"
TEST_KID = "pytest-session"
TOKEN_ALG = "EdDSA"


@pytest.fixture(scope="session")
def token_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(scope="session")
def token_public_pem(token_key: Ed25519PrivateKey) -> str:
    return token_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


@pytest.fixture
def make_token(token_key: Ed25519PrivateKey) -> Callable[..., str]:
    """Factory: make_token(sub="u-1", scopes=["orchards:read"], ttl=300, **extra_claims)."""

    def _make(
        sub: str = "user-0001",
        scopes: list[str] | tuple[str, ...] = ("orchards:read",),
        ttl: int = 300,
        **extra: object,
    ) -> str:
        now = dt.datetime.now(dt.timezone.utc)
        claims = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": sub,
            "scope": " ".join(scopes),
            "iat": now,
            "nbf": now,
            "exp": now + dt.timedelta(seconds=ttl),
            "jti": uuid.uuid4().hex,
            **extra,
        }
        return jwt.encode(claims, token_key, algorithm=TOKEN_ALG, headers={"kid": TEST_KID})

    return _make


@pytest.fixture
def expired_token(make_token: Callable[..., str]) -> str:
    return make_token(ttl=-60)


@pytest.fixture
def settings(token_public_pem: str) -> Settings:
    return Settings(
        database_url="sqlite+pysqlite:///:memory:",
        jwt_issuer=ISSUER,
        jwt_audience=AUDIENCE,
        jwt_public_keys={TEST_KID: token_public_pem},
        jwt_algorithms=[TOKEN_ALG],
    )


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    app = create_app(settings)
    with TestClient(app) as c:
        yield c


@pytest.fixture
def auth_headers(make_token: Callable[..., str]) -> dict[str, str]:
    return {"Authorization": f"Bearer {make_token()}"}
