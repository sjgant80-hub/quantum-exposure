import hashlib
from pathlib import Path

CHUNK = 1 << 20


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def legacy_md5(path: Path) -> str:
    # the old mirror still publishes .md5 files next to each tarball
    return hashlib.md5(path.read_bytes(), usedforsecurity=False).hexdigest()


def short_id(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=16).hexdigest()
