use anyhow::Result;
use courierust::courierust_tls::TlsAcceptor;
use std::sync::Arc;

pub fn load_or_generate_https_server_config(
    cert_file: &str,
    key_file: &str,
    common_name: &str,
) -> Result<Arc<TlsAcceptor>> {
    crate::core::transport::server_acceptor(
        cert_file,
        key_file,
        "",
        common_name,
        vec![b"http/1.1".to_vec()],
    )
}
