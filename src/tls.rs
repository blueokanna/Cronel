#[path = "tls_server_cert.rs"]
mod server_cert;
#[path = "tls_sni.rs"]
mod sni;

pub use server_cert::load_or_generate_https_server_config;
pub use sni::{PrefixedStream, peek_client_hello_sni};

pub(crate) fn valid_server_name(name: &str) -> bool {
    name.parse::<std::net::IpAddr>().is_ok() || valid_dns_name(name)
}

fn valid_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .rsplit('.')
            .next()
            .is_some_and(|label| !label.bytes().all(|b| b.is_ascii_digit()))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
