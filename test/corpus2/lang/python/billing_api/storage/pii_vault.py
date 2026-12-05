"""Field-level encryption for PII columns.

Card-holder names, billing addresses and tax ids are encrypted before they
reach Postgres. Keys come from passphrases held in the secrets manager: the
first passphrase encrypts, every one of them can decrypt, which is how we
rotate without a big-bang re-encrypt (see ``PiiVault.rotate_column``).
"""
from __future__ import annotations

import base64
import os
from functools import lru_cache
from typing import Iterable, Iterator

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# Cost chosen so one derive takes ~80 ms on the API pods; it only runs at boot.
SCRYPT_COST = {"length": 32, "n": 2 ** 15, "r": 8, "p": 1}


class PiiDecryptError(Exception):
    pass


def _fernet_key(passphrase: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, **SCRYPT_COST)
    raw = kdf.derive(passphrase.encode("utf-8"))
    return base64.urlsafe_b64encode(raw)


def _passphrases() -> list[str]:
    phrases = [p.strip() for p in os.environ.get("PII_PASSPHRASES", "").split(",") if p.strip()]
    if not phrases:
        raise RuntimeError("PII_PASSPHRASES is empty; refusing to start without a PII key")
    return phrases


@lru_cache(maxsize=1)
def _keyring() -> MultiFernet:
    salt = base64.b64decode(os.environ["PII_KEY_SALT"])
    return MultiFernet([Fernet(_fernet_key(p, salt)) for p in _passphrases()])


class PiiVault:
    """Thin wrapper so callers never touch the keyring directly."""

    def encrypt(self, value: str | None) -> str | None:
        if value is None:
            return None
        return _keyring().encrypt(value.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str | None, *, max_age: int | None = None) -> str | None:
        if token is None:
            return None
        try:
            return _keyring().decrypt(token.encode("ascii"), ttl=max_age).decode("utf-8")
        except InvalidToken as exc:
            raise PiiDecryptError(
                "PII token failed authentication or was made with a retired key"
            ) from exc

    def rotate(self, token: str) -> str:
        return _keyring().rotate(token.encode("ascii")).decode("ascii")

    def rotate_column(self, rows: Iterable[tuple[int, str]]) -> Iterator[tuple[int, str]]:
        for pk, token in rows:
            yield pk, self.rotate(token)


vault = PiiVault()
