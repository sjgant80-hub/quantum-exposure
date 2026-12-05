from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa

PARAMS = dh.generate_parameters(generator=2, key_size=2048)


def legacy_sign(data: bytes):
    key = dsa.generate_private_key(key_size=2048)
    return key.sign(data, hashes.SHA256()), key.public_key()


def shared_secret(peer_public) -> bytes:
    priv = PARAMS.generate_private_key()
    return priv.exchange(peer_public)
