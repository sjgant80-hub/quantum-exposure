//! Envelope sealing for the document vault.
//!
//! Blob layout: `suite (1) | nonce (12) | ciphertext+tag`. The suite byte lets
//! us read old blobs after the default changes; the ARM edge boxes without AES
//! instructions are configured for the ChaCha suite.

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
    Aes256Gcm,
};
use chacha20poly1305::ChaCha20Poly1305;
use serde::Deserialize;
use thiserror::Error;

const NONCE_LEN: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Suite {
    Aes256Gcm,
    Chacha20Poly1305,
}

impl Suite {
    fn tag(self) -> u8 {
        match self {
            Suite::Aes256Gcm => 1,
            Suite::Chacha20Poly1305 => 2,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, SealError> {
        match tag {
            1 => Ok(Suite::Aes256Gcm),
            2 => Ok(Suite::Chacha20Poly1305),
            other => Err(SealError::UnknownSuite(other)),
        }
    }
}

#[derive(Debug, Error)]
pub enum SealError {
    #[error("unknown suite tag {0}")]
    UnknownSuite(u8),
    #[error("blob too short")]
    Truncated,
    #[error("encryption failed")]
    Encrypt,
    #[error("blob failed authentication")]
    Open,
}

/// Seal `plaintext` under a 256-bit data key; `aad` binds the blob to its document id.
pub fn seal(suite: Suite, key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, SealError> {
    let msg = Payload { msg: plaintext, aad };
    let (nonce, ct) = match suite {
        Suite::Aes256Gcm => {
            let cipher = Aes256Gcm::new(aes_gcm::Key::<Aes256Gcm>::from_slice(key));
            let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
            let ct = cipher.encrypt(&nonce, msg).map_err(|_| SealError::Encrypt)?;
            (nonce.to_vec(), ct)
        }
        Suite::Chacha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key));
            let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
            let ct = cipher.encrypt(&nonce, msg).map_err(|_| SealError::Encrypt)?;
            (nonce.to_vec(), ct)
        }
    };
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(suite.tag());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open(key: &[u8; 32], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, SealError> {
    if blob.len() < 1 + NONCE_LEN {
        return Err(SealError::Truncated);
    }
    let suite = Suite::from_tag(blob[0])?;
    let (nonce, ct) = blob[1..].split_at(NONCE_LEN);
    let msg = Payload { msg: ct, aad };
    match suite {
        Suite::Aes256Gcm => Aes256Gcm::new(aes_gcm::Key::<Aes256Gcm>::from_slice(key))
            .decrypt(aes_gcm::Nonce::from_slice(nonce), msg)
            .map_err(|_| SealError::Open),
        Suite::Chacha20Poly1305 => ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key))
            .decrypt(chacha20poly1305::Nonce::from_slice(nonce), msg)
            .map_err(|_| SealError::Open),
    }
}
