from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def session_key(peer_public_pem: bytes) -> tuple[bytes, bytes]:
    ours = ec.generate_private_key(ec.SECP256R1())
    peer = serialization.load_pem_public_key(peer_public_pem)
    shared = ours.exchange(ec.ECDH(), peer)
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"handshake v2",
    ).derive(shared)
    our_pub = ours.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return key, our_pub
