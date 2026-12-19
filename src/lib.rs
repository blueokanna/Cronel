//! Reverse tunnels for services behind NAT.
//!
//! The default build exposes the [wire protocol](proto) without a Tokio runtime.
//! Enable `runtime` to embed the client, `cli` for the client and server binaries,
//! or `cloudflare-edge` for the named tunnel connector. `app` exposes the Flutter
//! Rust Bridge API. The documentation on docs.rs includes all features.
//!
//! # Reading and writing frames
//!
//! Append to a reusable buffer with [`proto::Message::encode_frame_into`].
//! [`proto::Message::decode_frame`] consumes a single complete frame and returns
//! its codec so a response can use the same encoding.
//!
//! ```rust
//! use cronel::proto::{Codec, Message, msg::Ping};
//!
//! let mut buffer = Vec::new();
//! let ping = Message::Ping(Ping::default());
//! ping.encode_frame_into(Codec::Binary, &mut buffer)?;
//! let mut input = buffer.as_slice();
//! let Some((Message::Ping(_), Codec::Binary)) = Message::decode_frame(&mut input)? else {
//!     panic!("expected a complete binary ping");
//! };
//! assert!(input.is_empty());
//! # Ok::<(), cronel::proto::FrameError>(())
//! ```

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
fn system_roots() -> anyhow::Result<courierust::courierust_tls::RootStore> {
    use courierust::courierust_tls::RootStore;
    let mut store = RootStore::new();
    #[cfg(not(target_os = "android"))]
    store
        .load_system()
        .map_err(|e| anyhow::anyhow!("read system trust anchors: {e}"))?;
    #[cfg(target_os = "android")]
    {
        for path in [
            "/apex/com.android.conscrypt/cacerts",
            "/system/etc/security/cacerts",
        ] {
            let Ok(entries) = std::fs::read_dir(path) else {
                continue;
            };
            for entry in entries.flatten() {
                if let Ok(text) = std::fs::read_to_string(entry.path()) {
                    let _ = store.add_pem(&text);
                }
            }
            if !store.is_empty() {
                break;
            }
        }
    }
    anyhow::ensure!(!store.is_empty(), "no system trust anchors found");
    Ok(store)
}
