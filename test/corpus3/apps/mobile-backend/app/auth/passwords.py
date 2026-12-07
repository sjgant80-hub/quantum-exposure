"""Password hashing for app users (app.accounts.Account).

New and re-hashed passwords use Argon2id via argon2-cffi. Accounts imported from
the 2016 PHP app still carry "sha1$<salt>$<hex>" hashes; they verify once on the
old scheme and are re-hashed on the spot.
"""
from __future__ import annotations

import hashlib
import hmac
import logging

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

log = logging.getLogger(__name__)

# Tuned on the production API nodes to roughly 45 ms per hash (load test, March).
_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=64 * 1024,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

LEGACY_PREFIX = "sha1$"


def hash_password(raw: str) -> str:
    return _hasher.hash(raw)


def _check_legacy(stored: str, raw: str) -> bool:
    try:
        _, salt, digest = stored.split("$", 2)
    except ValueError:
        return False
    candidate = hashlib.sha1((salt + raw).encode("utf-8")).hexdigest()
    return hmac.compare_digest(candidate, digest)


def verify_password(account, raw: str) -> bool:
    """Check a password and upgrade the stored hash when needed. Saves the account."""
    stored = account.password_hash or ""

    if stored.startswith(LEGACY_PREFIX):
        if not _check_legacy(stored, raw):
            return False
        account.password_hash = _hasher.hash(raw)
        account.save(update_fields=["password_hash"])
        log.info("account %s upgraded from legacy password hash", account.pk)
        return True

    try:
        _hasher.verify(stored, raw)
    except VerifyMismatchError:
        return False
    except (InvalidHashError, VerificationError):
        log.warning("account %s has an unreadable password hash", account.pk)
        return False

    if _hasher.check_needs_rehash(stored):
        account.password_hash = _hasher.hash(raw)
        account.save(update_fields=["password_hash"])
    return True
