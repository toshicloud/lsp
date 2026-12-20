//! Server selection, workspace confinement and pool configuration.
mod bridge;
mod lifecycle;
mod queries;
mod status;
use crate::{LspBridge, LspError, SpawnHook};
pub use status::{ClientStatus, PoolStatus};

use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::client::LspClient;
use crate::detect::{ServerCatalog, ServerSpec, language, parse_server_overrides};
use crate::hardening::checked_options;
use crate::trust::{is_trusted_root, security_boundary, workspace_root};
use crate::{ENV_LSP_SERVERS, ENV_LSP_TRUSTED_ROOTS, lsp_enabled_from_env};
use crate::{LspConfig, LspDiagnosticsState as State};
use lifecycle::Shared;

/// Default maximum number of warm language servers.
pub const DEFAULT_MAX_CLIENTS: usize = 8;

/// Pool-wide startup and eviction policy.
#[derive(Clone)]
#[non_exhaustive]
pub struct LspPoolConfig {
    /// Default enable switch when the query omits it.
    pub default_enabled: bool,
    /// Retire clients unused for this long.
    pub idle_ttl: Duration,
    /// Maximum provider startup time.
    pub connect_timeout: Duration,
    /// Host-supplied server catalog entries.
    pub overrides: Vec<ServerSpec>,
    /// Allow discovery of built-in servers on PATH.
    pub allow_path_discovery: bool,
    /// Explicitly trusted workspace roots.
    pub trusted_roots: Vec<PathBuf>,
    /// Maximum initialized clients, at least one.
    pub max_clients: usize,
    /// Soft Linux RSS limit for server leaders, excluding descendants. Ignored elsewhere.
    pub max_total_rss_bytes: Option<u64>,
    /// Host command wrapper applied after workspace checks.
    pub spawn_hook: Option<Arc<dyn SpawnHook>>,
}

impl std::fmt::Debug for LspPoolConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LspPoolConfig")
            .field("default_enabled", &self.default_enabled)
            .field("idle_ttl", &self.idle_ttl)
            .field("connect_timeout", &self.connect_timeout)
            .field("overrides", &self.overrides)
            .field("allow_path_discovery", &self.allow_path_discovery)
            .field("trusted_roots", &self.trusted_roots)
            .field("max_clients", &self.max_clients)
            .field("max_total_rss_bytes", &self.max_total_rss_bytes)
            .field("spawn_hook", &self.spawn_hook.is_some())
            .finish()
    }
}

impl LspPoolConfig {
    /// Load the enable switch, trusted roots and server overrides from the environment.
    pub fn from_env() -> Self {
        let raw = std::env::var(ENV_LSP_SERVERS).unwrap_or_default();
        let roots = std::env::var_os(ENV_LSP_TRUSTED_ROOTS).unwrap_or_default();
        Self {
            trusted_roots: std::env::split_paths(&roots)
                .filter(|path| path.is_absolute())
                .collect(),
            default_enabled: lsp_enabled_from_env(),
            overrides: parse_server_overrides(&raw),
            ..Default::default()
        }
    }

    /// Default enable switch when the query omits it.
    #[must_use]
    pub fn with_default_enabled(mut self, value: bool) -> Self {
        self.default_enabled = value;
        self
    }
    /// Retire clients unused for this long.
    #[must_use]
    pub fn with_idle_ttl(mut self, value: Duration) -> Self {
        self.idle_ttl = value;
        self
    }
    /// Maximum provider startup time.
    #[must_use]
    pub fn with_connect_timeout(mut self, value: Duration) -> Self {
        self.connect_timeout = value;
        self
    }
    /// Host-supplied server catalog entries.
    #[must_use]
    pub fn with_overrides(mut self, value: Vec<ServerSpec>) -> Self {
        self.overrides = value;
        self
    }
    /// Allow discovery of built-in servers on PATH.
    #[must_use]
    pub fn with_allow_path_discovery(mut self, value: bool) -> Self {
        self.allow_path_discovery = value;
        self
    }
    /// Explicitly trusted workspace roots.
    #[must_use]
    pub fn with_trusted_roots(mut self, value: Vec<PathBuf>) -> Self {
        self.trusted_roots = value;
        self
    }
    /// Maximum initialized clients, at least one.
    #[must_use]
    pub fn with_max_clients(mut self, value: usize) -> Self {
        self.max_clients = value;
        self
    }
    /// Soft Linux RSS limit for server leaders, excluding descendants. Ignored elsewhere.
    #[must_use]
    pub fn with_max_total_rss_bytes(mut self, value: u64) -> Self {
        self.max_total_rss_bytes = Some(value);
        self
    }
    /// Host command wrapper applied after workspace checks.
    #[must_use]
    pub fn with_spawn_hook(mut self, value: Arc<dyn SpawnHook>) -> Self {
        self.spawn_hook = Some(value);
        self
    }
}

impl Default for LspPoolConfig {
    fn default() -> Self {
        Self {
            default_enabled: true,
            idle_ttl: Duration::from_secs(600),
            connect_timeout: Duration::from_secs(15),
            overrides: Vec::new(),
            allow_path_discovery: true,
            trusted_roots: Vec::new(),
            max_clients: DEFAULT_MAX_CLIENTS,
            max_total_rss_bytes: None,
            spawn_hook: None,
        }
    }
}

/// Resolve an existing file without permitting traversal outside the caller root.
pub fn resolve_confined_path(root: &str, file_path: &str) -> Option<(PathBuf, String)> {
    let path = Path::new(file_path);
    if root.is_empty() || path.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    let root = Path::new(root).canonicalize().ok()?;
    let real = root.join(path).canonicalize().ok()?;
    if !root.is_dir() || !real.is_file() || !real.starts_with(&root) {
        return None;
    }
    Some((root, real.to_str()?.into()))
}

// Trust and the environment exclusion boundary must both match for reuse.
type PoolKey = (PathBuf, String, String, Vec<String>, bool, PathBuf);

#[derive(Clone)]
struct Entry {
    client: Arc<LspClient>,
    epoch: u64,
    last_used: Instant,
}

/// Shared, lazy language server pool. Dropping it shuts down its children.
pub struct WarmLspPool {
    trusted_roots: Vec<PathBuf>,
    default_enabled: bool,
    shared: Arc<Shared>,
    catalog: ServerCatalog,
    connect_timeout: Duration,
    reaper: Mutex<Option<JoinHandle<()>>>,
}

fn unavailable(reason: &str) -> State {
    State::Unavailable {
        reason: reason.into(),
    }
}

struct Target {
    caller_root: PathBuf,
    key: PoolKey,
    path: String,
    spec: ServerSpec,
}

impl WarmLspPool {
    /// Build a pool with environment defaults.
    pub fn from_env() -> Self {
        Self::with_config(LspPoolConfig::from_env())
    }

    /// Build a dormant pool with explicit policy.
    pub fn with_config(config: LspPoolConfig) -> Self {
        let shared = Arc::new(Shared::new(&config));
        Self {
            default_enabled: config.default_enabled,
            trusted_roots: config.trusted_roots,
            shared,
            catalog: ServerCatalog {
                overrides: config.overrides,
                allow_path_discovery: config.allow_path_discovery,
            },
            connect_timeout: config.connect_timeout,
            reaper: Mutex::new(None),
        }
    }
    /// Whether the pool currently has a background reaper thread.
    pub fn reaper_started(&self) -> bool {
        self.reaper
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    fn target(&self, root: &str, path: &str, config: &LspConfig) -> Result<Target, LspError> {
        if !self.is_enabled(config) {
            return Err(LspError::Disabled);
        }
        config.validate()?;
        let (caller_root, path) = resolve_confined_path(root, path).ok_or(LspError::InvalidPath)?;
        let file = Path::new(&path);
        let ext = file
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let mut root = workspace_root(&caller_root, file, language(&ext));
        let mut security_root = security_boundary(&caller_root, &root);
        let spec = self
            .catalog
            .resolve_with_overrides_for_root(Some(&security_root), file, &config.servers)
            .ok_or(LspError::NoServer)?;
        if spec.language_id != language(&ext) {
            root = workspace_root(&caller_root, file, &spec.language_id);
            security_root = security_boundary(&caller_root, &root);
        }
        let trusted = is_trusted_root(&security_root, &self.trusted_roots);
        checked_options(&root, &security_root, &spec, trusted).map_err(|reason| {
            LspError::UntrustedWorkspace {
                reason: reason.into(),
            }
        })?;
        Ok(Target {
            caller_root,
            key: (
                root,
                spec.id.clone(),
                spec.command.clone(),
                spec.args.clone(),
                trusted,
                security_root,
            ),
            path,
            spec,
        })
    }
}
impl Drop for WarmLspPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}
