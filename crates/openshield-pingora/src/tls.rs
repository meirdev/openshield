//! Checking the certificate before the listener needs it.

use pingora::tls::{ServerConfig, install_default_crypto_provider, load_certs_and_key_files};

use crate::config::TlsConfig;

/// Load the certificate and key the way the listener will. Pingora panics on
/// a bad pair, but only in the listener's thread: the process would stay up
/// without serving anything.
pub fn check(config: &TlsConfig) -> Result<(), String> {
    let TlsConfig { cert, key } = config;
    let err = |reason: String| {
        format!(
            "certificate {} with key {}: {reason}",
            cert.display(),
            key.display()
        )
    };
    let (Some(cert), Some(key)) = (cert.to_str(), key.to_str()) else {
        return Err(err("paths must be valid UTF-8".into()));
    };
    let (certs, key) = load_certs_and_key_files(cert, key)
        .map_err(|e| err(e.to_string()))?
        .ok_or_else(|| err("no certificate or no private key found".into()))?;
    install_default_crypto_provider();
    ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| err(e.to_string()))?;
    Ok(())
}
