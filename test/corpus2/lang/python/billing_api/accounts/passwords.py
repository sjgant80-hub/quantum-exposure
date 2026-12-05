"""Password hashing for customer accounts.

New hashes go through passlib. Accounts imported from the old PHP storefront
(2019 acquisition) still carry ``legacy$md5$<salt>$<hex>`` hashes; those are
checked once and re-hashed on the next successful login, so the legacy branch
shrinks to nothing over time.
"""
from __future__ import annotations

import hashlib
import hmac
import logging

from passlib.context import CryptContext

from billing_api.accounts.models import Account

log = logging.getLogger(__name__)

pwd_context = CryptContext(
    schemes=["argon2"],
    deprecated="auto",
    argon2__type="ID",
    argon2__memory_cost=64 * 1024,  # KiB
    argon2__time_cost=3,
    argon2__parallelism=2,
)

LEGACY_PREFIX = "legacy$md5$"


def hash_password(plain: str) -> str:
    return pwd_context.hash(plain)


def _check_legacy(stored: str, plain: str) -> bool:
    try:
        salt, expected = stored[len(LEGACY_PREFIX):].split("$", 1)
    except ValueError:
        log.warning("malformed legacy password hash")
        return False
    candidate = hashlib.md5((salt + plain).encode("utf-8")).hexdigest()
    return hmac.compare_digest(candidate, expected.lower())


def check_password(account: Account, plain: str) -> bool:
    stored = account.password_hash or ""

    if stored.startswith(LEGACY_PREFIX):
        if not _check_legacy(stored, plain):
            return False
        account.password_hash = hash_password(plain)
        account.save(update_fields=["password_hash"])
        log.info("upgraded legacy password hash for account %s", account.pk)
        return True

    valid, replacement = pwd_context.verify_and_update(plain, stored)
    if valid and replacement:
        account.password_hash = replacement
        account.save(update_fields=["password_hash"])
    return valid
