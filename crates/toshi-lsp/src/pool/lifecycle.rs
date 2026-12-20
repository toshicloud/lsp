//! Cold starts, restart, idle eviction and orderly process shutdown.
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::{Entry, PoolKey, Target, WarmLspPool, resolve_confined_path, unavailable};
use crate::client::LspClient;
use crate::detect::ServerSpec;
use crate::protocol::path_to_file_uri;
use crate::trust::security_boundary;
use crate::{DISABLED_REASON, LspBridge, LspConfig, LspDiagnosticsState as State};

#[derive(Default)]
pub(super) struct Registry {
    pub(super) clients: HashMap<PoolKey, Entry>,
    warming: HashMap<PoolKey, Arc<AtomicBool>>,
    warmups: Vec<JoinHandle<()>>,
    languages: HashMap<PoolKey, HashSet<String>>,
    failures: HashMap<PoolKey, (u32, Instant)>,
    retired: Vec<Arc<LspClient>>,
    next_epoch: u64,
    shutting_down: bool,
}

fn cooldown(failures: u32) -> Duration {
    Duration::from_secs((1u64 << failures.min(6)).min(60))
}

impl Registry {
    pub(super) fn failed(&mut self, key: &PoolKey) {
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

pub(super) struct Shared {
    registry: Mutex<Registry>,
    pub(super) changed: Condvar,
    ttl: Duration,
    max_clients: usize,
}

impl Shared {
    pub(super) fn new(ttl: Duration, max_clients: usize) -> Self {
        Self {
            registry: Mutex::default(),
            changed: Condvar::new(),
            ttl,
            max_clients,
        }
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn warm(&self, key: PoolKey, server: ServerSpec, timeout: Duration, cancel: Arc<AtomicBool>) {
        let mut registry = self.lock();
        if !registry.shutting_down && !cancel.load(Ordering::Acquire) {
            drop(registry);
            let result = LspClient::spawn_with_security_root(
                &key.0,
                &key.5,
                &server,
                timeout,
                key.4,
                Some(&cancel),
            );
            registry = self.lock();
            if registry.shutting_down || cancel.load(Ordering::Acquire) {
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
                        registry.languages.remove(&oldest);
                        registry.retired.push(entry.client);
                    }
                    registry.failures.remove(&key);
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
            let registry = &mut *reg;
            registry.clients.retain(|key, entry| {
                let left = self.ttl.saturating_sub(entry.last_used.elapsed());
                if stop || left.is_zero() {
                    registry.languages.remove(key);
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

impl WarmLspPool {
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

    pub(super) fn acquire(&self, target: &Target, trigger: bool) -> Result<Entry, State> {
        let mut registry = self.shared.lock();
        let key = &target.key;
        if registry.shutting_down {
            return Err(unavailable("pool shut down"));
        }
        if registry.clients.contains_key(key) || registry.warming.contains_key(key) {
            registry
                .languages
                .entry(key.clone())
                .or_default()
                .insert(target.spec.language_id.clone());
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
                registry.languages.remove(key);
                registry.retired.push(old.client);
                self.shared.changed.notify_all();
            }
        }
        let warming = || State::Warming {
            server: key.1.clone(),
        };
        if registry.warming.contains_key(key) {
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
        if registry.warming.len() >= self.shared.max_clients {
            return Err(unavailable("warmup capacity reached"));
        }
        if self.ensure_reaper_started().is_err() {
            return Err(unavailable("reaper startup failed"));
        }
        let cancel = Arc::new(AtomicBool::new(false));
        registry.warming.insert(key.clone(), cancel.clone());
        registry
            .languages
            .entry(key.clone())
            .or_default()
            .insert(target.spec.language_id.clone());
        registry.warmups.retain(|handle| !handle.is_finished());
        let shared = self.shared.clone();
        let spec = target.spec.clone();
        let owned = key.clone();
        let timeout = self.connect_timeout;
        let Ok(handle) = thread::Builder::new()
            .name("toshi-lsp-warm".into())
            .spawn(move || shared.warm(owned, spec, timeout, cancel))
        else {
            registry.warming.remove(key);
            self.shared.changed.notify_all();
            registry.languages.remove(key);
            return Err(unavailable("warmup failed"));
        };
        registry.warmups.push(handle);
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
                r.warming.contains_key(&target.key) && !r.shutting_down
            })
            .unwrap_or_else(PoisonError::into_inner);
        if registry.shutting_down {
            return Err("pool shut down".into());
        }
        if registry.warming.contains_key(&target.key) {
            return Err("language server startup timed out".into());
        }
        if !registry.clients.contains_key(&target.key) {
            return Err("language server failed to start".into());
        }
        Ok(())
    }

    /// Wait up to five seconds for pending warmups to finish, then report
    /// whether the pool has any clients. This does not start a server.
    pub fn wait_for_start(&self) -> bool {
        let reg = self.shared.lock();
        let (reg, _) = self
            .shared
            .changed
            .wait_timeout_while(reg, Duration::from_secs(5), |r| !r.warming.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
        !reg.clients.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn child_pid(&self) -> Option<u32> {
        self.shared
            .lock()
            .clients
            .values()
            .next()?
            .client
            .child_pid()
    }

    /// Retire the workspace's provider for a language. The next query starts it again.
    pub fn restart(&self, root: &str, language: &str) {
        let Ok(root) = Path::new(root).canonicalize() else {
            return;
        };
        let mut registry = self.shared.lock();
        let keys: Vec<_> = registry
            .languages
            .iter()
            .filter(|(key, languages)| {
                security_boundary(&root, &key.0) == key.5 && languages.contains(language)
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            registry.failures.remove(&key);
            registry.languages.remove(&key);
            if let Some(cancel) = registry.warming.get(&key) {
                cancel.store(true, Ordering::Release);
            }
            if let Some(entry) = registry.clients.remove(&key) {
                registry.retired.push(entry.client);
            }
        }
        self.shared.changed.notify_all();
    }

    fn warm_files(&self, root: &str, paths: &[&str]) -> Vec<(Arc<LspClient>, Vec<String>)> {
        let Ok(caller) = Path::new(root).canonicalize() else {
            return Vec::new();
        };
        let files: Vec<_> = paths
            .iter()
            .filter_map(|path| {
                let (_, path) = resolve_confined_path(root, path)?;
                Some(path)
            })
            .collect();
        self.shared
            .lock()
            .clients
            .iter()
            .filter(|(key, _)| security_boundary(&caller, &key.0) == key.5)
            .filter_map(|(key, entry)| {
                let uris: Vec<_> = files
                    .iter()
                    .map(Path::new)
                    .filter(|path| path.starts_with(&key.0))
                    .map(path_to_file_uri)
                    .collect();
                (!uris.is_empty()).then(|| (entry.client.clone(), uris))
            })
            .collect()
    }

    /// Notify warm workspaces of changed files on disk. Returns the number of servers notified.
    pub fn notify_files_changed(&self, root: &str, paths: &[&str]) -> usize {
        self.warm_files(root, paths)
            .into_iter()
            .map(|(client, uris)| {
                let changes = uris
                    .into_iter()
                    .map(|uri| serde_json::json!({"uri":uri,"type":2}))
                    .collect();
                usize::from(client.files_changed(changes))
            })
            .sum()
    }

    /// Close unpinned documents and discard their cached diagnostics. Returns the number closed.
    pub fn close_documents(&self, root: &str, paths: &[&str]) -> usize {
        self.warm_files(root, paths)
            .into_iter()
            .map(|(client, uris)| uris.iter().filter(|uri| client.close_document(uri)).count())
            .sum()
    }

    pub fn shutdown(&self) {
        let mut registry = self.shared.lock();
        registry.shutting_down = true;
        for cancel in registry.warming.values() {
            cancel.store(true, Ordering::Release);
        }
        let handles = std::mem::take(&mut registry.warmups);
        drop(registry);
        self.shared.changed.notify_all();
        for handle in handles {
            let _ = handle.join();
        }
        let mut reaper = self.reaper.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(handle) = reaper.take() else { return };
        let _ = handle.join();
    }
}
