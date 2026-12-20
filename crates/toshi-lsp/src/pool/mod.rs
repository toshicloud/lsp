//! Server selection, workspace confinement and pool configuration.
mod bridge;
mod lifecycle;
mod queries;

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

pub const DEFAULT_MAX_CLIENTS: usize = 8;

pub struct LspPoolConfig {
    pub default_enabled: bool,
    pub idle_ttl: Duration,
    pub connect_timeout: Duration,
    pub overrides: Vec<ServerSpec>,
    pub allow_path_discovery: bool,
    pub trusted_roots: Vec<PathBuf>,
    pub max_clients: usize,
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
        }
    }
}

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
    pub fn from_env() -> Self {
        let raw = std::env::var(ENV_LSP_SERVERS).unwrap_or_default();
        let roots = std::env::var_os(ENV_LSP_TRUSTED_ROOTS).unwrap_or_default();
        Self::with_config(LspPoolConfig {
            trusted_roots: std::env::split_paths(&roots)
                .filter(|path| path.is_absolute())
                .collect(),
            default_enabled: lsp_enabled_from_env(),
            overrides: parse_server_overrides(&raw),
            ..Default::default()
        })
    }

    pub fn with_config(config: LspPoolConfig) -> Self {
        let shared = Arc::new(Shared::new(config.idle_ttl, config.max_clients.max(1)));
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

    fn target(&self, root: &str, path: &str, config: &LspConfig) -> Result<Target, State> {
        config.validate().map_err(unavailable)?;
        let (caller_root, path) = resolve_confined_path(root, path)
            .ok_or_else(|| unavailable("file outside workspace or missing"))?;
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
            .ok_or_else(|| unavailable("no language server"))?;
        if spec.language_id != language(&ext) {
            root = workspace_root(&caller_root, file, &spec.language_id);
            security_root = security_boundary(&caller_root, &root);
        }
        let trusted = is_trusted_root(&security_root, &self.trusted_roots);
        checked_options(&root, &security_root, &spec, trusted).map_err(unavailable)?;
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
