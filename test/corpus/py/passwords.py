import hashlib
import hmac


def _legacy(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", password.encode(), salt, 1000)


def _current(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=64)


def check(stored: dict, password: str) -> bool:
    fn = _legacy if stored["scheme"] == "v1" else _current
    return hmac.compare_digest(fn(password, stored["salt"]), stored["hash"])
