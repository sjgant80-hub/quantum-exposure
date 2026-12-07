use ring::hmac;

pub struct WebhookVerifier {
    key: hmac::Key,
}

impl WebhookVerifier {
    pub fn new(secret: &[u8]) -> Self {
        WebhookVerifier { key: hmac::Key::new(hmac::HMAC_SHA256, secret) }
    }

    /// `header` looks like "t=1699999999,v1=<hex>"
    pub fn verify(&self, header: &str, body: &[u8]) -> bool {
        let Some(sig_hex) = header.split(',').find_map(|p| p.strip_prefix("v1=")) else {
            log::warn!("webhook without v1 field");
            return false;
        };
        let Ok(sig) = hex::decode(sig_hex) else {
            return false;
        };
        hmac::verify(&self.key, body, &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage() {
        let v = WebhookVerifier::new(b"s3cret-for-tests");
        assert!(!v.verify("v1=zz", b"{}"));
    }
}
