import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Encrypts the local notes database blob and authenticates the sync payloads.
class VaultCipher {
  VaultCipher(this._key) {
    if (_key.length != 32) {
      throw ArgumentError('vault key must be 32 bytes, got ${_key.length}');
    }
  }

  final Uint8List _key;

  Uint8List encrypt(Uint8List plain, Uint8List nonce) {
    final cipher = GCMBlockCipher(AESEngine())
      ..init(true, AEADParameters(KeyParameter(_key), 128, nonce, Uint8List(0)));
    return cipher.process(plain);
  }

  Uint8List decrypt(Uint8List sealed, Uint8List nonce) {
    final cipher = GCMBlockCipher(AESEngine())
      ..init(false, AEADParameters(KeyParameter(_key), 128, nonce, Uint8List(0)));
    return cipher.process(sealed);
  }

  /// Tag for the sync envelope; compared by the server with the shared secret.
  Uint8List syncTag(Uint8List payload, Uint8List sharedSecret) {
    final mac = HMac(SHA256Digest(), 64)..init(KeyParameter(sharedSecret));
    mac.update(payload, 0, payload.length);
    final out = Uint8List(mac.macSize);
    mac.doFinal(out, 0);
    return out;
  }
}
