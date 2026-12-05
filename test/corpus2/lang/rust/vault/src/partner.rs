//! HTTP transport to the clearing partner.
//!
//! The partner terminates on an appliance that only completes a handshake on
//! TLS 1.2; offering 1.3 makes it reset the connection. Until their upgrade
//! lands (ticket CLR-2291) this client is pinned to 1.2. Everything else in
//! the vault uses the default client in `http.rs`.

use std::{sync::Arc, time::Duration};

use rustls::{version, ClientConfig};
use rustls_platform_verifier::BuilderVerifierExt;

const PARTNER_TIMEOUT: Duration = Duration::from_secs(20);

pub fn partner_tls() -> Result<ClientConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS12])?
        .with_platform_verifier()
        .with_no_client_auth();
    Ok(config)
}

pub fn partner_client() -> anyhow::Result<reqwest::Client> {
    let tls = partner_tls()?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .https_only(true)
        .timeout(PARTNER_TIMEOUT)
        .pool_idle_timeout(Duration::from_secs(30))
        .user_agent(concat!("vault/", env!("CARGO_PKG_VERSION")))
        .build()?;
    Ok(client)
}
