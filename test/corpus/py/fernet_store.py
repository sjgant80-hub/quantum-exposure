import os

from cryptography.fernet import Fernet, InvalidToken

_f = Fernet(os.environ["FIELD_KEY"])


def seal(value: str) -> bytes:
    return _f.encrypt(value.encode())


def unseal(token: bytes) -> str | None:
    try:
        return _f.decrypt(token, ttl=86400).decode()
    except InvalidToken:
        return None
