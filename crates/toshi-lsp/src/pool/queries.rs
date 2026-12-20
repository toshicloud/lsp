//! Pin only the queried document while waiting for a language server.
use std::path::Path;
use std::time::{Duration, Instant};

use super::{Entry, Target, WarmLspPool};
use crate::client::{DocPin, LspClient};
use crate::protocol::{MAX_FRAME_BYTES, path_to_file_uri};
use crate::semantic::SEMANTIC_TIMEOUT;
use crate::trust::read_bounded;
use crate::{LspError, LspQueryState, QueryOptions};

impl WarmLspPool {
    pub(super) fn semantic<T>(
        &self,
        root: &str,
        path: &str,
        opts: &QueryOptions<'_>,
        query: impl FnOnce(&LspClient, &Path, &str, Duration) -> Result<T, LspError>,
    ) -> LspQueryState<T> {
        let start = Instant::now();
        let timeout = opts.timeout.unwrap_or(SEMANTIC_TIMEOUT);
        let run = || {
            let target = self.target(root, path, opts.config())?;
            let entry =
                self.acquire_query(&target, opts, timeout.saturating_sub(start.elapsed()))?;
            let (_pin, uri, _, _) =
                sync_disk(&entry, &target, start, timeout).ok_or(LspError::RequestFailed)?;
            let remaining = timeout
                .checked_sub(start.elapsed())
                .ok_or(LspError::Timeout)?;
            let value = query(&entry.client, &target.caller_root, &uri, remaining)?;
            if start.elapsed() >= timeout {
                return Err(LspError::Timeout);
            }
            if self
                .shared
                .lock()
                .clients
                .get(&target.key)
                .is_none_or(|current| current.epoch != entry.epoch)
            {
                return Err(LspError::RequestFailed);
            }
            Ok(value)
        };
        match run() {
            Ok(value) => LspQueryState::Ready(value),
            Err(LspError::Warming) => LspQueryState::Warming,
            Err(error) => LspQueryState::Unavailable(Some(error.to_string())),
        }
    }

    pub(super) fn semantic_list<T>(
        &self,
        root: &str,
        path: &str,
        opts: &QueryOptions<'_>,
        query: impl FnOnce(&LspClient, &Path, &str, Duration) -> Result<Vec<T>, LspError>,
    ) -> LspQueryState<Vec<T>> {
        if opts.max_results == 0 {
            return LspQueryState::Ready(Vec::new());
        }
        self.semantic(root, path, opts, query).map(|mut items| {
            items.truncate(opts.max_results);
            items
        })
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
