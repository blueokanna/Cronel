use anyhow::{Context, Result};
use rustls::ServerConfig;
use rustls::pki_types::PrivateKeyDer;
use std::sync::Arc;

pub fn load_or_generate_https_server_config(
    cert_file: &str,
    key_file: &str,
    common_name: &str,
) -> Result<Arc<ServerConfig>> {
    crate::core::transport::install_ring_provider()?;

    let (certs, key) = if cert_file.trim().is_empty() || key_file.trim().is_empty() {
        tracing::info!(
            cn = %common_name,
            "plugin TLS: certFile/keyFile empty — generating ephemeral self-signed cert"
        );
        let identity = crate::core::transport::generate_self_signed_cert(common_name)?;
        let key = PrivateKeyDer::Pkcs8(identity.key);
        (identity.certs, key)
    } else {
        crate::core::transport::load_pem_cert_key(cert_file, key_file)?
    };

    let mut cfg = ServerConfig::builder_with_provider(crate::tls_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build https plugin ServerConfig")?;

    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}
