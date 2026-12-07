//! Release signing for vaultd bundles.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use std::fmt;

#[derive(Debug)]
pub enum SignError {
    BadSignature,
    Malformed(&'static str),
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignError::BadSignature => write!(f, "signature did not verify"),
            SignError::Malformed(w) => write!(f, "malformed input: {w}"),
        }
    }
}

impl std::error::Error for SignError {}

pub struct ReleaseKey {
    sk: SigningKey,
}

impl ReleaseKey {
    pub fn generate() -> Self {
        let mut rng = OsRng;
        Self { sk: SigningKey::generate(&mut rng) }
    }

    pub fn public(&self) -> VerifyingKey {
        self.sk.verifying_key()
    }

    /// Sign the content fingerprint of a bundle, not the bundle itself.
    pub fn sign_bundle(&self, bundle: &[u8]) -> (Vec<u8>, Signature) {
        let fp = blake3::hash(bundle);
        let sig = self.sk.sign(fp.as_bytes());
        (fp.as_bytes().to_vec(), sig)
    }
}

pub fn check_bundle(pk: &VerifyingKey, bundle: &[u8], sig_bytes: &[u8]) -> Result<(), SignError> {
    let arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| SignError::Malformed("signature length"))?;
    let sig = Signature::from_bytes(&arr);
    let fp = blake3::hash(bundle);
    pk.verify(fp.as_bytes(), &sig).map_err(|_| SignError::BadSignature)
}
