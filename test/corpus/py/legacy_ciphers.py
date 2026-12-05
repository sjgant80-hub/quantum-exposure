"""Readers for archives written by the 2009-2015 desktop client."""
from Crypto.Cipher import DES, DES3, ARC4
from Crypto.Util.Padding import unpad


def read_v1(blob: bytes, key8: bytes) -> bytes:
    iv, body = blob[:8], blob[8:]
    return unpad(DES.new(key8, DES.MODE_CBC, iv).decrypt(body), 8)


def read_v2(blob: bytes, key24: bytes) -> bytes:
    cipher = DES3.new(key24, DES3.MODE_CBC, iv=blob[:8])
    return unpad(cipher.decrypt(blob[8:]), DES3.block_size)


def read_stream(blob: bytes, key: bytes) -> bytes:
    return ARC4.new(key).decrypt(blob)
