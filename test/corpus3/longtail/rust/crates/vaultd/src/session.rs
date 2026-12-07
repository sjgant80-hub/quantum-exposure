use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use rand_core::OsRng;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};

const INFO: &[u8] = b"vaultd session v2";

pub struct Handshake {
    secret: EphemeralSecret,
    pub public: PublicKey,
}

impl Handshake {
    pub fn start() -> Self {
        let secret = EphemeralSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Handshake { secret, public }
    }

    pub fn finish(self, peer: &PublicKey) -> Session {
        let shared = self.secret.diffie_hellman(peer);
        let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(INFO, &mut key).expect("32 bytes is a valid HKDF length");
        Session { cipher: ChaCha20Poly1305::new((&key).into()), counter: 0 }
    }
}

pub struct Session {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

impl Session {
    fn next_nonce(&mut self) -> Nonce {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter += 1;
        *Nonce::from_slice(&n)
    }

    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>, chacha20poly1305::Error> {
        let nonce = self.next_nonce();
        self.cipher.encrypt(&nonce, plain)
    }

    pub fn open(&mut self, ct: &[u8]) -> Result<Vec<u8>, chacha20poly1305::Error> {
        let nonce = self.next_nonce();
        self.cipher.decrypt(&nonce, ct)
    }
}
