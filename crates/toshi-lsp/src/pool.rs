use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::{
    DISABLED_REASON, LspBridge, LspCallEdge, LspConfig, LspDiagnosticsState as State,
    LspDocumentSymbol, LspLocation,
};

use super::client::{CALL_HIERARCHY_TIMEOUT, Documents, LspClient};
use super::detect::{ServerCatalog, ServerSpec, language, parse_server_overrides};
use super::hardening::{checked_options, is_pyright, is_rust_analyzer, is_ts_server};
use super::protocol::{MAX_FRAME_BYTES, path_to_file_uri};
use super::semantic::SEMANTIC_TIMEOUT;
use super::trust::{is_trusted_root, read_bounded, security_boundary, workspace_root};
use super::{ENV_LSP_SERVERS, ENV_LSP_TRUSTED_ROOTS, lsp_enabled_from_env};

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

#[derive(Default)]
struct Registry {
    clients: HashMap<PoolKey, Entry>,
    warming: HashSet<PoolKey>,
    failures: HashMap<PoolKey, (u32, Instant)>,
    retired: Vec<Arc<LspClient>>,
    next_epoch: u64,
    shutting_down: bool,
}

fn cooldown(failures: u32) -> Duration {
    Duration::from_secs((1u64 << failures.min(6)).min(60))
}

impl Registry {
    fn failed(&mut self, key: &PoolKey) {
        let failures = self
            .failures
            .get(key)
            .map_or(0, |(count, _)| count.saturating_add(1));
        self.failures
            .insert(key.clone(), (failures, Instant::now() + cooldown(failures)));
        if let Some(entry) = self.clients.remove(key) {
            self.retired.push(entry.client);
        }
    }
}

struct Shared {
    registry: Mutex<Registry>,
    changed: Condvar,
    ttl: Duration,
    max_clients: usize,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn warm(&self, key: PoolKey, server: ServerSpec, timeout: Duration) {
        let mut registry = self.lock();
        if !registry.shutting_down {
            drop(registry);
            let result =
                LspClient::spawn_with_security_root(&key.0, &key.5, &server, timeout, key.4);
            registry = self.lock();
            if registry.shutting_down {
                drop(registry);
                if let Ok(client) = result {
                    client.shutdown();
                }
                let mut registry = self.lock();
                registry.warming.remove(&key);
                self.changed.notify_all();
                return;
            }
            match result {
                Ok(client) if client.alive() => {
                    if registry.clients.len() >= self.max_clients
                        && let Some(oldest) = registry
                            .clients
                            .iter()
                            .min_by_key(|(_, entry)| entry.last_used)
                            .map(|(key, _)| key.clone())
                        && let Some(entry) = registry.clients.remove(&oldest)
                    {
                        registry.retired.push(entry.client);
                    }
                    registry.next_epoch += 1;
                    let epoch = registry.next_epoch;
                    registry.clients.insert(
                        key.clone(),
                        Entry {
                            client: Arc::new(client),
                            epoch,
                            last_used: Instant::now(),
                        },
                    );
                }
                Ok(client) => {
                    registry.retired.push(Arc::new(client));
                    registry.failed(&key);
                }
                Err(_) => registry.failed(&key),
            }
        }
        registry.warming.remove(&key);
        self.changed.notify_all();
    }

    // Only the reaper waits for a retired process, never an edit or a search.
    fn reap(&self) {
        let mut reg = self.lock();
        loop {
            let stop = reg.shutting_down;
            let mut wait = Duration::from_secs(600);
            let mut retired = std::mem::take(&mut reg.retired);
            reg.clients.retain(|_, entry| {
                let left = self.ttl.saturating_sub(entry.last_used.elapsed());
                if stop || left.is_zero() {
                    retired.push(entry.client.clone());
                    false
                } else {
                    wait = wait.min(left);
                    true
                }
            });
            if !retired.is_empty() {
                drop(reg);
                for client in retired {
                    client.shutdown();
                }
                reg = self.lock();
            } else if stop && reg.warming.is_empty() {
                return;
            } else {
                reg = self
                    .changed
                    .wait_timeout(reg, wait)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        }
    }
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
        let shared = Arc::new(Shared {
            registry: Mutex::default(),
            changed: Condvar::new(),
            ttl: config.idle_ttl,
            max_clients: config.max_clients.max(1),
        });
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

    // Called with the registry locked, after checking shutdown and before admitting a warmup.
    fn ensure_reaper_started(&self) -> std::io::Result<()> {
        let mut reaper = self.reaper.lock().unwrap_or_else(PoisonError::into_inner);
        if reaper.is_none() {
            let owner = self.shared.clone();
            *reaper = Some(
                thread::Builder::new()
                    .name("toshi-lsp-reap".into())
                    .spawn(move || owner.reap())?,
            );
        }
        Ok(())
    }

    /// Whether the pool currently has a background reaper thread.
    pub fn reaper_started(&self) -> bool {
        self.reaper.lock().unwrap().is_some()
    }

    fn target(&self, root: &str, path: &str, config: &LspConfig) -> Result<Target, State> {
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
        if !trusted && (is_ts_server(&spec) || is_pyright(&spec) || is_rust_analyzer(&spec)) {
            checked_options(&root, &security_root, &spec, trusted).map_err(unavailable)?;
        }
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

    fn acquire(&self, target: &Target, trigger: bool) -> Result<Entry, State> {
        let mut registry = self.shared.lock();
        let key = &target.key;
        if registry.shutting_down {
            return Err(unavailable("pool shut down"));
        }
        if let Some(entry) = registry.clients.get_mut(key) {
            if !entry.client.alive() {
                registry.failed(key);
                self.shared.changed.notify_all();
                return Err(unavailable("server exited"));
            }
            if entry.last_used.elapsed() < self.shared.ttl {
                entry.last_used = Instant::now();
                return Ok(entry.clone());
            }
            if let Some(old) = registry.clients.remove(key) {
                registry.retired.push(old.client);
                self.shared.changed.notify_all();
            }
        }
        let warming = || State::Warming {
            server: key.1.clone(),
        };
        if registry.warming.contains(key) {
            return Err(warming());
        }
        if registry
            .failures
            .get(key)
            .is_some_and(|(_, until)| *until > Instant::now())
        {
            return Err(unavailable("server in crash cooldown"));
        }
        if !trigger {
            return Err(unavailable("server cold"));
        }
        if self.ensure_reaper_started().is_err() {
            return Err(unavailable("reaper startup failed"));
        }
        registry.warming.insert(key.clone());
        let shared = self.shared.clone();
        let spec = target.spec.clone();
        let owned = key.clone();
        let timeout = self.connect_timeout;
        if thread::Builder::new()
            .name("toshi-lsp-warm".into())
            .spawn(move || shared.warm(owned, spec, timeout))
            .is_err()
        {
            registry.warming.remove(key);
            self.shared.changed.notify_all();
            return Err(unavailable("warmup failed"));
        }
        Err(warming())
    }

    /// Start the provider for this file, waiting up to the configured connection timeout.
    /// Unlike diagnostics, this does not require the server to publish any results.
    pub fn ensure_ready(&self, root: &str, path: &str, config: &LspConfig) -> Result<(), String> {
        if !self.is_enabled(config) {
            return Err(DISABLED_REASON.into());
        }
        let reason = |state| match state {
            State::Unavailable { reason } => reason,
            _ => unreachable!("only unavailable targets have no provider"),
        };
        let target = self.target(root, path, config).map_err(reason)?;
        match self.acquire(&target, true) {
            Ok(_) => return Ok(()),
            Err(State::Warming { .. }) => {}
            Err(state) => return Err(reason(state)),
        }
        let (registry, _) = self
            .shared
            .changed
            .wait_timeout_while(self.shared.lock(), self.connect_timeout, |r| {
                r.warming.contains(&target.key) && !r.shutting_down
            })
            .unwrap_or_else(PoisonError::into_inner);
        if registry.shutting_down {
            return Err("pool shut down".into());
        }
        if registry.warming.contains(&target.key) {
            return Err("language server startup timed out".into());
        }
        if !registry.clients.contains_key(&target.key) {
            return Err("language server failed to start".into());
        }
        Ok(())
    }

    fn prepare_semantic(
        &self,
        root: &str,
        rel_path: &str,
        config: &LspConfig,
        timeout: Duration,
    ) -> Option<(Target, Entry, Instant)> {
        if !self.is_enabled(config) || timeout.is_zero() {
            return None;
        }
        let start = Instant::now();
        let target = self.target(root, rel_path, config).ok()?;
        let entry = self.acquire(&target, true).ok()?;
        Some((target, entry, start))
    }

    fn semantic<T: Default>(
        &self,
        root: &str,
        path: &str,
        config: &LspConfig,
        query: impl FnOnce(&LspClient, &Path, &str, Duration) -> T,
    ) -> T {
        let Some((target, entry, start)) =
            self.prepare_semantic(root, path, config, SEMANTIC_TIMEOUT)
        else {
            return T::default();
        };
        let Some((_docs, uri, _, _)) = sync_disk(&entry, &target, start, SEMANTIC_TIMEOUT) else {
            return T::default();
        };
        let remaining = SEMANTIC_TIMEOUT.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return T::default();
        }
        query(&entry.client, &target.caller_root, &uri, remaining)
    }

    /// Wait up to five seconds for pending warmups to finish, then report
    /// whether the pool has any clients. This does not start a server.
    pub fn wait_for_start(&self) -> bool {
        let reg = self.shared.lock();
        let (reg, _) = self
            .shared
            .changed
            .wait_timeout_while(reg, Duration::from_secs(5), |r| !r.warming.is_empty())
            .unwrap();
        !reg.clients.is_empty()
    }

    #[cfg(test)]
    pub(super) fn child_pid(&self) -> Option<u32> {
        self.shared
            .lock()
            .clients
            .values()
            .next()?
            .client
            .child_pid()
    }

    pub fn shutdown(&self) {
        self.shared.lock().shutting_down = true;
        self.shared.changed.notify_all();
        let mut reaper = self.reaper.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(handle) = reaper.take() else { return };
        let _ = handle.join();
    }
}

impl Drop for WarmLspPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// Hold the document lease through the query so a concurrent close cannot
// invalidate the version fence or repopulate an evicted pull-cache entry.
fn sync_disk<'a>(
    entry: &'a Entry,
    target: &Target,
    start: Instant,
    timeout: Duration,
) -> Option<(Documents<'a>, String, u64, u64)> {
    let path = Path::new(&target.path);
    let text = read_bounded(path, MAX_FRAME_BYTES).ok()?;
    let uri = path_to_file_uri(path);
    let mut docs = entry
        .client
        .documents(timeout.checked_sub(start.elapsed())?)?;
    let (version, seq) = docs.sync(&uri, &target.spec.language_id, &text)?;
    Some((docs, uri, version, seq))
}

impl LspBridge for WarmLspPool {
    fn is_enabled(&self, config: &LspConfig) -> bool {
        config.enabled.unwrap_or(self.default_enabled)
    }

    fn goto_definition(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        config: &LspConfig,
    ) -> Vec<LspLocation> {
        self.semantic(root, rel_path, config, |client, root, uri, remaining| {
            client.goto_definition(root, uri, line, character, remaining)
        })
    }

    fn find_references(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        include_declaration: bool,
        max_results: usize,
        config: &LspConfig,
    ) -> Vec<LspLocation> {
        if max_results == 0 {
            return Vec::new();
        }
        self.semantic(root, rel_path, config, |client, root, uri, remaining| {
            client.find_references(
                root,
                uri,
                line,
                character,
                include_declaration,
                max_results,
                remaining,
            )
        })
    }

    fn hover_info(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        config: &LspConfig,
    ) -> Option<String> {
        self.semantic(root, rel_path, config, |client, _, uri, remaining| {
            client.hover_info(uri, line, character, remaining)
        })
    }

    fn document_symbols(
        &self,
        root: &str,
        rel_path: &str,
        max_results: usize,
        config: &LspConfig,
    ) -> Vec<LspDocumentSymbol> {
        if max_results == 0 {
            return Vec::new();
        }
        self.semantic(root, rel_path, config, |client, root, uri, remaining| {
            client.document_symbols(root, uri, max_results, remaining)
        })
    }

    fn sync_warm_documents(&self, root: &str, files: &[(&str, &str)], timeout: Duration) -> usize {
        self.sync_warm_documents_with_config(root, files, timeout, &LspConfig::default())
    }

    fn sync_warm_documents_with_config(
        &self,
        root: &str,
        files: &[(&str, &str)],
        timeout: Duration,
        config: &LspConfig,
    ) -> usize {
        if !self.is_enabled(config) {
            return 0;
        }
        let start = Instant::now();
        let mut groups = HashMap::<PoolKey, (Entry, Vec<_>)>::new();
        for &(path, text) in files {
            if start.elapsed() >= timeout {
                break;
            }
            if let Ok(target) = self.target(root, path, config)
                && let Ok(entry) = self.acquire(&target, false)
            {
                groups
                    .entry(target.key)
                    .or_insert_with(|| (entry, Vec::new()))
                    .1
                    .push((
                        path_to_file_uri(Path::new(&target.path)),
                        target.spec.language_id,
                        text,
                    ));
            }
        }
        let mut synced = 0;
        for (entry, files) in groups.into_values() {
            if let Some(mut docs) = entry
                .client
                .documents(timeout.saturating_sub(start.elapsed()))
            {
                for (uri, language, text) in files {
                    if start.elapsed() >= timeout || docs.sync(&uri, &language, text).is_none() {
                        break;
                    }
                    synced += 1;
                }
            }
        }
        synced
    }

    fn warm_diagnostics(
        &self,
        root: &str,
        file_path: &str,
        timeout: Duration,
        trigger_warm_on_cold: bool,
    ) -> State {
        self.warm_diagnostics_with_config(
            root,
            file_path,
            timeout,
            trigger_warm_on_cold,
            &LspConfig::default(),
        )
    }

    fn warm_diagnostics_with_config(
        &self,
        root: &str,
        file_path: &str,
        timeout: Duration,
        trigger_warm_on_cold: bool,
        config: &LspConfig,
    ) -> State {
        if !self.is_enabled(config) {
            return unavailable(DISABLED_REASON);
        }
        let start = Instant::now();
        let target = match self.target(root, file_path, config) {
            Ok(t) => t,
            Err(state) => return state,
        };
        let entry = match self.acquire(&target, trigger_warm_on_cold) {
            Ok(entry) => entry,
            Err(state) => return state,
        };
        let Some((_docs, uri, version, seq)) = sync_disk(&entry, &target, start, timeout) else {
            return unavailable("document sync failed");
        };
        let remaining = timeout.saturating_sub(start.elapsed());
        let diagnostics =
            entry
                .client
                .query_diagnostics_from(&target.caller_root, &uri, version, seq, remaining);
        let mut registry = self.shared.lock();
        if registry
            .clients
            .get(&target.key)
            .is_none_or(|current| current.epoch != entry.epoch)
        {
            return unavailable("server retired");
        }
        if !entry.client.alive() {
            registry.failed(&target.key);
            self.shared.changed.notify_all();
            return unavailable("server exited");
        }
        let Some(diagnostics) = diagnostics else {
            return unavailable("diagnostics unavailable or timed out");
        };
        registry.failures.remove(&target.key);
        State::Ready {
            provider: target.key.1,
            provider_epoch: entry.epoch,
            diagnostics,
        }
    }

    fn incoming_call_edges(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
    ) -> Vec<LspCallEdge> {
        self.incoming_call_edges_with_timeout(
            root,
            rel_path,
            line,
            character,
            CALL_HIERARCHY_TIMEOUT,
        )
    }

    fn incoming_call_edges_with_timeout(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        timeout: Duration,
    ) -> Vec<LspCallEdge> {
        self.incoming_call_edges_with_config(
            root,
            rel_path,
            line,
            character,
            timeout,
            &LspConfig::default(),
        )
    }

    fn incoming_call_edges_with_config(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        timeout: Duration,
        config: &LspConfig,
    ) -> Vec<LspCallEdge> {
        if !self.is_enabled(config) || timeout.is_zero() {
            return Vec::new();
        }
        let timeout = timeout.min(CALL_HIERARCHY_TIMEOUT);
        let start = Instant::now();
        let Ok(target) = self.target(root, rel_path, config) else {
            return Vec::new();
        };
        let Ok(entry) = self.acquire(&target, false) else {
            return Vec::new();
        };
        let Some((docs, uri, _, _)) = sync_disk(&entry, &target, start, timeout) else {
            return Vec::new();
        };
        let remaining = timeout.saturating_sub(start.elapsed());
        entry.client.incoming_call_edges_with_docs(
            &target.caller_root,
            &uri,
            line,
            character,
            remaining,
            Some(&docs),
        )
    }
}
