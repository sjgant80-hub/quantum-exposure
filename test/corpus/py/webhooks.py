import hashlib
import hmac as _hmac


def verify_github(secret: bytes, body: bytes, header: str) -> bool:
    if header.startswith("sha256="):
        mac = _hmac.new(secret, body, digestmod="sha256")
    else:  # old X-Hub-Signature header
        mac = _hmac.new(secret, body, hashlib.sha1)
    return _hmac.compare_digest(mac.hexdigest(), header.split("=", 1)[1])


def verify_legacy_partner(secret: bytes, body: bytes, sig: str) -> bool:
    expected = _hmac.new(secret, body, hashlib.md5).hexdigest()
    return _hmac.compare_digest(expected, sig)
