//! Signed payment receipts.
//!
//! A receipt is the canonical JSON body, a digest of that body (so support
//! staff can match a printed receipt against the ledger), and a detached
//! signature over the body.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey, SIGNATURE_LENGTH};
use ring::digest;
use serde::{Deserialize, Serialize};
use thiserror::Error;

static BODY_DIGEST: &digest::Algorithm = &digest::SHA384;

#[derive(Debug, Error)]
pub enum ReceiptError {
    #[error("receipt body is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("signature is malformed")]
    Malformed,
    #[error("signature does not verify")]
    BadSignature,
    #[error("body digest does not match the body")]
    DigestMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub order_id: String,
    pub amount_minor: i64,
    pub currency: String,
    pub issued_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedReceipt {
    pub body: String,
    pub body_digest: String,
    pub sig: String,
    pub key_id: String,
}

pub struct ReceiptSigner {
    key: SigningKey,
    key_id: String,
}

fn body_digest(body: &str) -> String {
    let d = digest::digest(BODY_DIGEST, body.as_bytes());
    B64.encode(d.as_ref())
}

impl ReceiptSigner {
    /// The 32-byte seed comes from the KMS-unwrapped key file at start-up.
    pub fn from_seed(seed: &[u8; 32], key_id: impl Into<String>) -> Self {
        Self {
            key: SigningKey::from_bytes(seed),
            key_id: key_id.into(),
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub fn sign(&self, receipt: &Receipt) -> Result<SignedReceipt, ReceiptError> {
        let body = serde_json::to_string(receipt)?;
        let sig: Signature = self.key.sign(body.as_bytes());
        Ok(SignedReceipt {
            body_digest: body_digest(&body),
            sig: B64.encode(sig.to_bytes()),
            key_id: self.key_id.clone(),
            body,
        })
    }
}

pub fn verify(vk: &VerifyingKey, signed: &SignedReceipt) -> Result<Receipt, ReceiptError> {
    if body_digest(&signed.body) != signed.body_digest {
        return Err(ReceiptError::DigestMismatch);
    }
    let raw = B64.decode(&signed.sig).map_err(|_| ReceiptError::Malformed)?;
    let bytes: [u8; SIGNATURE_LENGTH] = raw.as_slice().try_into().map_err(|_| ReceiptError::Malformed)?;
    let sig = Signature::from_bytes(&bytes);
    vk.verify(signed.body.as_bytes(), &sig)
        .map_err(|_| ReceiptError::BadSignature)?;
    Ok(serde_json::from_str(&signed.body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Receipt {
        Receipt {
            order_id: "ord_01HZX".into(),
            amount_minor: 4_250,
            currency: "GBP".into(),
            issued_at: "2026-03-02T10:15:00Z".into(),
        }
    }

    #[test]
    fn round_trip() {
        let signer = ReceiptSigner::from_seed(&[7u8; 32], "test");
        let signed = signer.sign(&sample()).unwrap();
        assert_eq!(verify(&signer.verifying_key(), &signed).unwrap(), sample());
    }

    #[test]
    fn tampered_body_is_rejected() {
        let signer = ReceiptSigner::from_seed(&[7u8; 32], "test");
        let mut signed = signer.sign(&sample()).unwrap();
        signed.body = signed.body.replace("4250", "425");
        assert!(verify(&signer.verifying_key(), &signed).is_err());
    }
}
