//! Pin only the queried document while waiting for a language server.
use std::path::Path;
use std::time::{Duration, Instant};

use super::{Entry, Target, WarmLspPool};
use crate::client::{DocPin, LspClient};
use crate::protocol::{MAX_FRAME_BYTES, path_to_file_uri};
use crate::semantic::SEMANTIC_TIMEOUT;
use crate::trust::read_bounded;
use crate::{LspBridge, LspConfig};

impl WarmLspPool {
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

    pub(super) fn semantic<T: Default>(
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
        let Some((_pin, uri, _, _)) = sync_disk(&entry, &target, start, SEMANTIC_TIMEOUT) else {
            return T::default();
        };
        let remaining = SEMANTIC_TIMEOUT.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return T::default();
        }
        query(&entry.client, &target.caller_root, &uri, remaining)
    }
}

pub(super) fn sync_disk<'a>(
    entry: &'a Entry,
    target: &Target,
    start: Instant,
    timeout: Duration,
) -> Option<(DocPin<'a>, String, u64, u64)> {
    let path = Path::new(&target.path);
    let text = read_bounded(path, MAX_FRAME_BYTES).ok()?;
    let uri = path_to_file_uri(path);
    let docs = entry
        .client
        .documents(timeout.checked_sub(start.elapsed())?)?;
    let (pin, version, seq) = docs.sync_disk(&uri, &target.spec.language_id, &text)?;
    Some((pin, uri, version, seq))
}
