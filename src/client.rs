//! Embed a tunnel client in an application with the `runtime` feature.
//!
//! Load the profile before starting the service. [`ClientHandle::start`] schedules
//! it on the current Tokio runtime and returns before the server accepts the
//! login. Use [`ClientHandle::status`] and [`ClientHandle::last_error`] to track
//! progress. Call [`ClientHandle::stop`] before shutting down the runtime.
//!
//! ```rust,no_run
//! use cronel::client::{ClientConfig, ClientHandle};
//! use std::path::PathBuf;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//!     let path = PathBuf::from("cronel.toml");
//!     let config = ClientConfig::load(&path)?;
//!     let client = ClientHandle::new();
//!     client.start(config, path)?;
//!     let signal = tokio::signal::ctrl_c().await;
//!     client.stop().await;
//!     signal?;
//!     Ok(())
//! }
//! ```

#[path = "client_connector.rs"]
mod connector;
#[path = "client_control.rs"]
mod control;
#[path = "client_handle.rs"]
mod handle;
#[path = "client_local_control.rs"]
pub mod local_control;
#[path = "client_plugin.rs"]
mod plugin;
#[path = "client_reload.rs"]
mod reload;
#[path = "client_service.rs"]
pub(crate) mod service;
#[path = "client_tunnel.rs"]
mod tunnel;

pub use crate::core::config::{ClientConfig, resolve_client_config_path};
pub use handle::{ClientHandle, ClientStatus, StartOptions};
pub use reload::{ReloadLevel, ReloadOutcome};
pub use service::Service;

pub use crate::core::VERSION;
