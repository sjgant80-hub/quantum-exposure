"""Device-to-device sync channel.

Each device has a long-term signing key (to announce itself) and a long-term
box key (to receive sealed bundles). A sync bundle is

    sign( len | box(bundle_key) | secretbox(payload, bundle_key) )

so the relay that stores bundles learns nothing and cannot forge one.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

import nacl.utils
from nacl.encoding import Base64Encoder
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.public import Box, PrivateKey, PublicKey
from nacl.secret import SecretBox
from nacl.signing import SigningKey, VerifyKey


class ChannelError(Exception):
    pass


@dataclass
class DeviceKeys:
    signing: SigningKey
    box: PrivateKey

    @classmethod
    def generate(cls) -> "DeviceKeys":
        return cls(signing=SigningKey.generate(), box=PrivateKey.generate())

    def announcement(self) -> dict:
        return {
            "verify_key": self.signing.verify_key.encode(Base64Encoder).decode(),
            "box_key": self.box.public_key.encode(Base64Encoder).decode(),
        }


@dataclass(frozen=True)
class Peer:
    verify_key: VerifyKey
    box_key: PublicKey

    @classmethod
    def from_announcement(cls, ann: dict) -> "Peer":
        return cls(
            verify_key=VerifyKey(ann["verify_key"], encoder=Base64Encoder),
            box_key=PublicKey(ann["box_key"], encoder=Base64Encoder),
        )


def seal_bundle(me: DeviceKeys, peer: Peer, payload: dict) -> bytes:
    bundle_key = nacl.utils.random(SecretBox.KEY_SIZE)
    body = SecretBox(bundle_key).encrypt(json.dumps(payload, separators=(",", ":")).encode())
    wrapped_key = Box(me.box, peer.box_key).encrypt(bundle_key)
    envelope = len(wrapped_key).to_bytes(2, "big") + bytes(wrapped_key) + bytes(body)
    return bytes(me.signing.sign(envelope))


def open_bundle(me: DeviceKeys, sender: Peer, signed: bytes) -> dict:
    try:
        envelope = sender.verify_key.verify(signed)
    except BadSignatureError as exc:
        raise ChannelError("bundle was not signed by the claimed sender") from exc

    n = int.from_bytes(envelope[:2], "big")
    wrapped_key, body = envelope[2 : 2 + n], envelope[2 + n :]
    try:
        bundle_key = Box(me.box, sender.box_key).decrypt(wrapped_key)
        return json.loads(SecretBox(bundle_key).decrypt(body))
    except CryptoError as exc:
        raise ChannelError("bundle could not be opened") from exc
