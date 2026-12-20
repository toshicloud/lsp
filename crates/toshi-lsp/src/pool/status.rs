//! Snapshots never hold the registry lock during process inspection.
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{PoolKey, WarmLspPool};

/// A point-in-time pool snapshot.
#[derive(Clone, Debug, serde::Serialize)]
#[non_exhaustive]
pub struct PoolStatus {
    /// Initialized providers, excluding retired processes.
    pub clients: Vec<ClientStatus>,
    /// Pending provider starts.
    pub warming: usize,
}

/// One language server process.
#[derive(Clone, Debug, serde::Serialize)]
#[non_exhaustive]
pub struct ClientStatus {
    /// Catalog server ID.
    pub server_id: String,
    /// Language server workspace.
    pub root: PathBuf,
    /// Language IDs sharing this process.
    pub languages: Vec<String>,
    /// Server process ID if the child has not been reaped.
    pub pid: Option<u32>,
    /// Pool generation, changed on replacement.
    pub epoch: u64,
    /// Time since the last checkout.
    pub idle: Duration,
    /// Resident memory of the leader only, if available.
    pub rss_bytes: Option<u64>,
}

impl WarmLspPool {
    /// Inspect live providers without starting or refreshing them.
    pub fn status(&self) -> PoolStatus {
        let reg = self.shared.lock();
        let warming = reg.warming.len();
        let clients = reg
            .clients
            .iter()
            .map(|(key, entry)| {
                let mut languages: Vec<_> = reg
                    .languages
                    .get(key)
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect();
                languages.sort();
                (key.1.clone(), key.0.clone(), languages, entry.clone())
            })
            .collect::<Vec<_>>();
        drop(reg);
        let mut clients: Vec<_> = clients
            .into_iter()
            .map(|(server_id, root, languages, entry)| {
                let pid = entry.client.child_pid();
                ClientStatus {
                    server_id,
                    root,
                    languages,
                    pid,
                    epoch: entry.epoch,
                    idle: entry.last_used.elapsed(),
                    rss_bytes: pid.and_then(process_rss_bytes),
                }
            })
            .collect();
        clients.sort_by_key(|c| c.epoch);
        PoolStatus { clients, warming }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn process_rss_bytes(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let rss = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?;
    rss.split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn process_rss_bytes(_: u32) -> Option<u64> {
    None
}

pub(super) struct Sample {
    pub key: PoolKey,
    pub epoch: u64,
    pub bytes: u64,
}

// Recheck generations and recency after sampling: a process may have been
// replaced or checked out while the reaper was reading the OS counters.
pub(super) fn select_rss_evictions(
    samples: Vec<Sample>,
    limit: u64,
    current: impl Fn(&PoolKey) -> Option<(u64, Instant)>,
) -> Vec<PoolKey> {
    let mut live: Vec<_> = samples
        .into_iter()
        .filter_map(|s| {
            let (epoch, used) = current(&s.key)?;
            (epoch == s.epoch && s.bytes != 0).then_some((used, s))
        })
        .collect();
    live.sort_by_key(|(used, s)| (*used, s.epoch));
    let mut total: u128 = live.iter().map(|(_, s)| u128::from(s.bytes)).sum();
    let mut evict = Vec::new();
    for (_, sample) in live {
        if total <= u128::from(limit) {
            break;
        }
        total -= u128::from(sample.bytes);
        evict.push(sample.key);
    }
    evict
}

#[test]
fn rss_rechecks_epochs_and_evicts_only_as_many_oldest_as_needed() {
    let now = Instant::now();
    let key = |id: &str| {
        (
            PathBuf::new(),
            id.to_owned(),
            String::new(),
            Vec::new(),
            false,
            PathBuf::new(),
        )
    };
    let samples = [("new", 3, 60), ("old", 2, 40), ("replaced", 1, 200)]
        .into_iter()
        .map(|(id, epoch, bytes)| Sample {
            key: key(id),
            epoch,
            bytes,
        })
        .collect();
    let evict = select_rss_evictions(samples, 60, |k| {
        Some(match k.1.as_str() {
            "new" => (3, now + Duration::from_secs(2)),
            "old" => (2, now + Duration::from_secs(1)),
            _ => (4, now),
        })
    });
    assert_eq!(evict, [key("old")]);
}
