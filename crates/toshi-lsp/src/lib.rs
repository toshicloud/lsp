//! Keep language servers warm across diagnostics and semantic queries.
//!
//! Create a [WarmLspPool] and import [LspBridge] for its query methods.
//! For one-shot queries, use [QueryOptions::with_wait_ready] to wait for initialization.
//!
//! ```
//! use toshi_lsp::{LspBridge, LspConfig, LspPoolConfig, LspQueryState, QueryOptions, WarmLspPool};
//! let pool = WarmLspPool::with_config(LspPoolConfig::default().with_max_clients(2));
//! let config = LspConfig { enabled: Some(false), ..Default::default() };
//! let opts = QueryOptions::default().with_config(&config);
//! let result = pool.goto_definition(".", "src/lib.rs", 0, 0, &opts);
//! assert!(matches!(result, LspQueryState::Unavailable(_)));
//! assert!(pool.status().clients.is_empty());
//! ```
//!
//! ```
//! use toshi_lsp::LspQueryState;
//! let result = LspQueryState::Ready(Vec::<String>::new());
//! assert_eq!(result.map(|items| items.len()).into_option(), Some(0));
//! ```

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod client;
pub mod detect;
pub(crate) mod hardening;
#[cfg(unix)]
pub mod peer_cred;
pub mod pool;
pub mod protocol;
mod sanitize;
pub(crate) mod semantic;
mod source;
mod spawn;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_catalog;
#[cfg(test)]
mod tests_concurrency;
#[cfg(test)]
mod tests_reliability;
#[cfg(test)]
mod tests_sanitize;
#[cfg(test)]
mod tests_security;
#[cfg(test)]
mod tests_semantic;
#[cfg(test)]
mod tests_toml_diff;
pub(crate) mod trust;
pub mod types;

use std::sync::{Arc, OnceLock};

pub use detect::{ServerCatalog, ServerSpec, parse_server_overrides};
pub use pool::{ClientStatus, LspPoolConfig, PoolStatus, WarmLspPool};
pub use source::resolve_symbol;
pub use spawn::{CommandSpec, SpawnContext, SpawnHook};
pub use types::*;

/// Environment variable controlling the default enable switch.
pub const ENV_LSP_ENABLED: &str = "TOSHI_LSP";
/// Environment variable containing JSON server overrides.
pub const ENV_LSP_SERVERS: &str = "TOSHI_LSP_SERVERS";
/// Environment path list of explicitly trusted roots.
pub const ENV_LSP_TRUSTED_ROOTS: &str = "TOSHI_LSP_TRUSTED_ROOTS";

/// Recognize affirmative environment values.
pub fn is_truthy_env(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Recognize negative environment values.
pub fn is_falsy_env(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

/// Resolve the enable switch, defaulting to enabled.
pub fn parse_lsp_enabled_env(raw: Option<&str>) -> bool {
    match raw {
        None => true,
        Some(value) if is_falsy_env(value) => false,
        Some(value) if is_truthy_env(value) => true,
        Some(_) => true,
    }
}

/// Read the enable switch from the current environment.
pub fn lsp_enabled_from_env() -> bool {
    parse_lsp_enabled_env(std::env::var(ENV_LSP_ENABLED).ok().as_deref())
}

static LSP_POOL: OnceLock<Arc<WarmLspPool>> = OnceLock::new();

/// The process-wide pool, configured from the environment on first use.
pub fn shared_lsp_pool() -> Arc<WarmLspPool> {
    LSP_POOL
        .get_or_init(|| Arc::new(WarmLspPool::from_env()))
        .clone()
}

/// Shut down the process-wide pool without creating it. Shutdown is terminal.
pub fn shutdown_if_started() {
    if let Some(pool) = LSP_POOL.get() {
        pool.shutdown();
    }
}
