"""Allow-list for algorithm names that arrive in client requests."""

BANNED = frozenset({"md5", "sha1", "des", "3des", "rc4"})
PREFERRED = ("sha256", "sha384", "ed25519")


def normalise(name: str) -> str:
    return name.strip().lower().replace("-", "")


def is_allowed(name: str) -> bool:
    n = normalise(name)
    return n not in BANNED and n in {p.replace("-", "") for p in PREFERRED}
