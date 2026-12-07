import 'dart:convert';

import 'package:cryptography/cryptography.dart';

class IdentityService {
  final _signer = Ed25519();

  // old accounts were stretched like this, keep until migration finishes
  final _legacyKdf = Pbkdf2(
    macAlgorithm: Hmac.sha1(),
    iterations: 10000,
    bits: 128,
  );

  Future<SimpleKeyPair> createIdentity() => _signer.newKeyPair();

  Future<String> signChallenge(SimpleKeyPair pair, String challenge) async {
    final sig = await _signer.sign(utf8.encode(challenge), keyPair: pair);
    return base64Url.encode(sig.bytes);
  }

  Future<bool> checkChallenge(
    SimplePublicKey pub,
    String challenge,
    String sigB64,
  ) async {
    final sig = Signature(base64Url.decode(sigB64), publicKey: pub);
    return _signer.verify(utf8.encode(challenge), signature: sig);
  }

  Future<List<int>> legacyUnlockKey(String pin, List<int> salt) async {
    final key = await _legacyKdf.deriveKeyFromPassword(password: pin, nonce: salt);
    return key.extractBytes();
  }
}
