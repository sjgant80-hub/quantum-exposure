use ring::signature::{self, UnparsedPublicKey};

/// Check that an update bundle was signed by the publisher's key.
pub fn verify_update(pubkey: &[u8], payload: &[u8], sig: &[u8]) -> bool {
    let key = UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, pubkey);
    key.verify(payload, sig).is_ok()
}

pub fn content_id(payload: &[u8]) -> String {
    blake3::hash(payload).to_hex().to_string()
}
