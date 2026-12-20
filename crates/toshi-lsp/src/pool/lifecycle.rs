//! Cold starts, restart, idle eviction and orderly process shutdown.
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::status::{Sample, process_rss_bytes, select_rss_evictions};
use super::{Entry, LspPoolConfig, PoolKey, Target, WarmLspPool, resolve_confined_path};
use crate::client::LspClient;
use crate::detect::ServerSpec;
use crate::protocol::path_to_file_uri;
use crate::trust::security_boundary;
use crate::{LspConfig, LspError, QueryOptions, SpawnHook};

#[derive(Default)]
pub(super) struct Registry {
    pub(super) clients: HashMap<PoolKey, Entry>,
    pub(super) warming: HashMap<PoolKey, Arc<AtomicBool>>,
    warmups: Vec<JoinHandle<()>>,
    pub(super) languages: HashMap<PoolKey, HashSet<String>>,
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
    max_total_rss_bytes: Option<u64>,
    spawn_hook: Option<Arc<dyn SpawnHook>>,
}

impl Shared {
    pub(super) fn new(config: &LspPoolConfig) -> Self {
        Self {
            registry: Mutex::default(),
            changed: Condvar::new(),
            ttl: config.idle_ttl,
            max_clients: config.max_clients.max(1),
            max_total_rss_bytes: if cfg!(target_os = "linux") {
                config.max_total_rss_bytes
            } else {
                None
            },
            spawn_hook: config.spawn_hook.clone(),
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
                self.spawn_hook.as_deref(),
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
            if !stop
                && let Some(limit) = self.max_total_rss_bytes
                && !reg.clients.is_empty()
            {
                let snapshot: Vec<_> = reg
                    .clients
                    .iter()
                    .map(|(key, entry)| (key.clone(), entry.epoch, entry.client.clone()))
                    .collect();
                drop(reg);
                let samples = snapshot
                    .into_iter()
                    .filter_map(|(key, epoch, client)| {
                        let bytes = process_rss_bytes(client.child_pid()?)?;
                        Some(Sample { key, epoch, bytes })
                    })
                    .collect();
                reg = self.lock();
                let evictions = select_rss_evictions(samples, limit, |key| {
                    reg.clients
                        .get(key)
                        .map(|entry| (entry.epoch, entry.last_used))
                });
                for key in evictions {
                    if let Some(entry) = reg.clients.remove(&key) {
                        reg.languages.remove(&key);
                        retired.push(entry.client);
                    }
                }
                // A notification can race with the unlocked sampling phase.
                if reg.shutting_down || !reg.retired.is_empty() {
                    reg.retired.extend(retired);
                    continue;
                }
                wait = wait.min(Duration::from_secs(15)).min(self.ttl);
            }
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

    pub(super) fn acquire(&self, target: &Target, trigger: bool) -> Result<Entry, LspError> {
        let mut registry = self.shared.lock();
        let key = &target.key;
        if registry.shutting_down {
            return Err(LspError::Shutdown);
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
                return Err(LspError::SpawnFailed {
                    message: "server exited".into(),
                });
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
        if registry.warming.contains_key(key) {
            return Err(LspError::Warming);
        }
        if registry
            .failures
            .get(key)
            .is_some_and(|(_, until)| *until > Instant::now())
        {
            return Err(LspError::Cooldown);
        }
        if !trigger {
            return Err(LspError::SpawnFailed {
                message: "server cold".into(),
            });
        }
        if registry.warming.len() >= self.shared.max_clients {
            return Err(LspError::SpawnFailed {
                message: "warmup capacity reached".into(),
            });
        }
        if self.ensure_reaper_started().is_err() {
            return Err(LspError::SpawnFailed {
                message: "reaper startup failed".into(),
            });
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
            return Err(LspError::SpawnFailed {
                message: "warmup failed".into(),
            });
        };
        registry.warmups.push(handle);
        Err(LspError::Warming)
    }

    pub(super) fn acquire_query(
        &self,
        target: &Target,
        opts: &QueryOptions<'_>,
        budget: Duration,
    ) -> Result<Entry, LspError> {
        if budget.is_zero() {
            return Err(LspError::Timeout);
        }
        match self.acquire(target, opts.trigger_warm) {
            Err(LspError::Warming) if opts.wait_ready => {}
            other => return other,
        }
        let (registry, _) = self
            .shared
            .changed
            .wait_timeout_while(self.shared.lock(), budget.min(self.connect_timeout), |r| {
                r.warming.contains_key(&target.key) && !r.shutting_down
            })
            .unwrap_or_else(PoisonError::into_inner);
        if registry.shutting_down {
            return Err(LspError::Shutdown);
        }
        if registry.warming.contains_key(&target.key) {
            return Err(LspError::Timeout);
        }
        if !registry.clients.contains_key(&target.key) {
            return Err(LspError::SpawnFailed {
                message: "language server failed to start".into(),
            });
        }
        drop(registry);
        self.acquire(target, false)
    }

    /// Wait up to the pool connection timeout for initialization, without requesting diagnostics.
    pub fn ensure_ready(&self, root: &str, path: &str, config: &LspConfig) -> Result<(), LspError> {
        let target = self.target(root, path, config)?;
        let opts = QueryOptions::default().with_wait_ready(true);
        self.acquire_query(&target, &opts, self.connect_timeout)
            .map(|_| ())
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
    pub(super) fn retire_language(&self, root: &str, language: &str) {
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
    pub(super) fn notify_warm_files(&self, root: &str, paths: &[&str]) -> usize {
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
    pub(super) fn close_warm_documents(&self, root: &str, paths: &[&str]) -> usize {
        self.warm_files(root, paths)
            .into_iter()
            .map(|(client, uris)| uris.iter().filter(|uri| client.close_document(uri)).count())
            .sum()
    }

    /// Stop admitting work, cancel startup and reap all children.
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
