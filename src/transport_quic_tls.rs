//! Quinn exposes its QUIC cryptography configuration through its Rustls backend.
use super::tls::{ALPN_CRONEL, roots};
use anyhow::{Context, Result, ensure};
use quinn::rustls::{
    self, ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use rcgen::{CertificateParams, KeyPair};
use std::sync::Arc;

pub struct GeneratedCert {
    pub certs: Vec<CertificateDer<'static>>,
    pub key: PrivatePkcs8KeyDer<'static>,
}

pub fn generate_self_signed_cert(common_name: &str) -> Result<GeneratedCert> {
    let mut params = CertificateParams::new(vec![common_name.to_string()])?;
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::new(127, 0, 0, 1),
        )));

    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivatePkcs8KeyDer::from(key_pair.serialize_der());

    Ok(GeneratedCert {
        certs: vec![cert_der],
        key: key_der,
    })
}

pub fn install_ring_provider() -> Result<()> {
    let _ = (*tls_provider()).clone().install_default();
    Ok(())
}

#[allow(deprecated)]
fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

pub fn load_pem_cert_key(
    cert_file: &str,
    key_file: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let identity = super::tls::load_identity(cert_file, key_file)?;
    let chain = identity
        .cert_chain()
        .iter()
        .cloned()
        .map(CertificateDer::from)
        .collect();
    let key =
        PrivateKeyDer::try_from(identity.private_key().to_vec()).map_err(anyhow::Error::msg)?;
    Ok((chain, key))
}

fn load_ca_roots(path: &str) -> Result<RootCertStore> {
    let certs = roots(path)?;
    let mut store = RootCertStore::empty();
    let (accepted, rejected) = store.add_parsable_certificates(
        certs
            .roots()
            .iter()
            .map(|root| CertificateDer::from(root.der.as_slice())),
    );
    ensure!(
        accepted != 0 && (path.is_empty() || rejected == 0),
        "invalid QUIC trust anchors"
    );
    Ok(store)
}

fn new_server_tls_config(
    cert_file: &str,
    key_file: &str,
    ca_path: &str,
) -> Result<Arc<ServerConfig>> {
    ensure!(
        cert_file.trim().is_empty() == key_file.trim().is_empty(),
        "certFile and keyFile must be configured together"
    );
    install_ring_provider()?;

    let (certs, key) = if cert_file.trim().is_empty() || key_file.trim().is_empty() {
        tracing::info!(
            "transport.tls: no certFile/keyFile — generating ephemeral self-signed cert"
        );
        let identity = generate_self_signed_cert("cronel-server")?;
        (identity.certs, PrivateKeyDer::Pkcs8(identity.key))
    } else {
        load_pem_cert_key(cert_file, key_file)?
    };

    let provider = tls_provider();
    let config = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = if ca_path.trim().is_empty() {
        config.with_no_client_auth()
    } else {
        let roots = load_ca_roots(ca_path)?;
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("build client cert verifier")?;
        config.with_client_cert_verifier(verifier)
    };

    let cfg = builder
        .with_single_cert(certs, key)
        .context("build rustls ServerConfig")?;

    Ok(Arc::new(cfg))
}

fn new_client_tls_config(
    cert_file: &str,
    key_file: &str,
    ca_path: &str,
) -> Result<Arc<ClientConfig>> {
    ensure!(
        cert_file.trim().is_empty() == key_file.trim().is_empty(),
        "certFile and keyFile must be configured together"
    );
    install_ring_provider()?;

    let provider = tls_provider();
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = config.with_root_certificates(load_ca_roots(ca_path)?);

    let cfg = if !cert_file.trim().is_empty() && !key_file.trim().is_empty() {
        let (certs, key) = load_pem_cert_key(cert_file, key_file)?;
        builder
            .with_client_auth_cert(certs, key)
            .context("load client certificate")?
    } else {
        builder.with_no_client_auth()
    };

    Ok(Arc::new(cfg))
}

pub fn server_crypto_from_tls_files(
    cert_file: &str,
    key_file: &str,
    ca_path: &str,
) -> Result<quinn::crypto::rustls::QuicServerConfig> {
    let mut cfg = (*new_server_tls_config(cert_file, key_file, ca_path)?).clone();
    cfg.alpn_protocols = vec![ALPN_CRONEL.to_vec()];

    quinn::crypto::rustls::QuicServerConfig::try_from(cfg)
        .map_err(|e| anyhow::anyhow!("QuicServerConfig: {e}"))
}

pub fn client_crypto_from_tls_files(
    cert_file: &str,
    key_file: &str,
    ca_path: &str,
) -> Result<quinn::crypto::rustls::QuicClientConfig> {
    let mut cfg = (*new_client_tls_config(cert_file, key_file, ca_path)?).clone();
    cfg.alpn_protocols = vec![ALPN_CRONEL.to_vec()];
    quinn::crypto::rustls::QuicClientConfig::try_from(cfg)
        .map_err(|e| anyhow::anyhow!("QuicClientConfig: {e}"))
}

pub fn server_crypto(
    certs: Vec<CertificateDer<'static>>,
    key: PrivatePkcs8KeyDer<'static>,
) -> Result<quinn::crypto::rustls::QuicServerConfig> {
    install_ring_provider()?;
    let mut cfg = ServerConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key.into())
        .context("build rustls ServerConfig")?;
    cfg.alpn_protocols = vec![ALPN_CRONEL.to_vec()];
    quinn::crypto::rustls::QuicServerConfig::try_from(cfg)
        .map_err(|e| anyhow::anyhow!("QuicServerConfig: {e}"))
}
