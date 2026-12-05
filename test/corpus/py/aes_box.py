import os

from Crypto.Cipher import AES
from Crypto.Hash import SHA3_256 as H

from settings import KEY_BYTES


def _key() -> bytes:
    k = bytes.fromhex(os.environ["BOX_KEY"])
    if len(k) != KEY_BYTES:
        raise ValueError("bad key length")
    return k


def seal(data: bytes) -> dict:
    c = AES.new(_key(), AES.MODE_GCM)
    ct, tag = c.encrypt_and_digest(data)
    return {"n": c.nonce.hex(), "ct": ct.hex(), "tag": tag.hex(), "id": H.new(data).hexdigest()}
