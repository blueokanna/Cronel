extern crate alloc;

#[cfg(feature = "runtime")]
pub mod client;
#[cfg(feature = "runtime")]
pub mod cloudflare;
#[cfg(feature = "runtime")]
pub mod core;
#[cfg(feature = "http")]
pub mod http;
pub mod proto;

#[cfg(all(target_os = "android", feature = "app"))]
mod android;
#[cfg(feature = "app")]
pub mod api;
#[cfg(feature = "app")]
mod cert;
#[cfg(feature = "app")]
mod client_log_layer;
#[cfg(feature = "app")]
mod frb_generated;
#[cfg(feature = "runtime")]
pub mod process_stats;

#[cfg(any(feature = "runtime", feature = "http"))]
#[allow(deprecated)]
fn tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    use std::sync::{Arc, OnceLock};
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}
