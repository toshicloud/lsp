//! Document synchronization, in-flight pins and independent push/pull snapshots.
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, MutexGuard, PoisonError, atomic::Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::LspClient;
use crate::DiagnosticItem;
use crate::protocol::{self, DocKey};
use serde_json::{Value, json};

struct Document {
    uri: String,
    last_used_seq: u64,
    version: u64,
    content: Arc<str>,
    saved: bool,
    batch_sync_seq: u64,
}

pub(super) struct CachedPull {
    refresh_epoch: u64,
    result_id: String,
    items: Vec<DiagnosticItem>,
}

#[derive(Default)]
pub(super) struct DocTable {
    docs: HashMap<DocKey, Document>,
    in_flight: HashMap<DocKey, usize>,
}

pub(crate) struct DocPin<'a> {
    client: &'a LspClient,
    key: DocKey,
}

impl Drop for DocPin<'_> {
    fn drop(&mut self) {
        let mut table = self
            .client
            .open_docs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = table.in_flight.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                table.in_flight.remove(&self.key);
                self.client.docs_ready.notify_all();
            }
        }
    }
}

impl LspClient {
    /// Acquire a bounded document synchronization lease.
    pub fn documents(&self, timeout: Duration) -> Option<Documents<'_>> {
        Some(Documents {
            client: self,
            start: Instant::now(),
            timeout,
        })
    }

    pub(super) fn open_text(&self, uri: &str) -> Option<Arc<str>> {
        Some(
            self.open_docs
                .lock()
                .ok()?
                .docs
                .get(&DocKey::from_uri(uri))?
                .content
                .clone(),
        )
    }

    pub(crate) fn close_document(&self, uri: &str) -> bool {
        let Ok(mut table) = self.open_docs.lock() else {
            return false;
        };
        self.close_locked(&mut table, &DocKey::from_uri(uri))
            .is_some()
    }

    fn close_locked(&self, table: &mut DocTable, key: &DocKey) -> Option<()> {
        if table.in_flight.contains_key(key) {
            return None;
        }
        let doc = table.docs.remove(key)?;
        self.pull_cache.lock().ok()?.remove(key);
        self.rpc.push.unwatch(key);
        self.notify(
            "textDocument/didClose",
            json!({"textDocument":{"uri":doc.uri}}),
        )
    }

    pub(crate) fn files_changed(&self, changes: Vec<Value>) -> bool {
        self.notify(
            "workspace/didChangeWatchedFiles",
            json!({"changes":changes}),
        )
        .is_some()
    }

    /// Collect diagnostics for the synchronized document version.
    pub fn query_diagnostics(
        &self,
        uri: &str,
        expected_version: u64,
        seq_before: u64,
        timeout: Duration,
    ) -> Option<Vec<DiagnosticItem>> {
        self.query_diagnostics_from(&self.root, uri, expected_version, seq_before, timeout)
    }

    pub(crate) fn query_diagnostics_from(
        &self,
        caller: &Path,
        uri: &str,
        expected_version: u64,
        seq_before: u64,
        timeout: Duration,
    ) -> Option<Vec<DiagnosticItem>> {
        let start = Instant::now();
        let remaining = || timeout.saturating_sub(start.elapsed());
        let path = protocol::file_uri_to_path(uri)?;
        let rel = path.strip_prefix(caller).ok()?.to_str()?;
        if !crate::is_safe_lsp_path(rel) {
            return None;
        }

        self.rpc.wait_settled(remaining());
        if !self.pull {
            let items =
                self.rpc
                    .push
                    .wait(uri, expected_version, seq_before, self.settle, remaining())?;
            return self.diagnostic_items(uri, rel, &items);
        }
        let pulled = self.pull_diagnostics(uri, rel, remaining());
        // Flycheck publications are independent of pull result IDs. Sample after
        // the response without imposing a debounce delay on pull-only servers.
        let pushed = self
            .rpc
            .push
            .wait(
                uri,
                expected_version,
                seq_before,
                Duration::ZERO,
                Duration::ZERO,
            )
            .and_then(|values| self.diagnostic_items(uri, rel, &values));
        if pulled.is_none() && pushed.as_ref().is_none_or(Vec::is_empty) {
            return None;
        }
        let mut seen = HashSet::new();
        Some(
            pulled
                .into_iter()
                .chain(pushed)
                .flatten()
                .filter(|item| seen.insert(item.clone()))
                .collect(),
        )
    }

    fn diagnostic_items(
        &self,
        uri: &str,
        rel: &str,
        values: &Value,
    ) -> Option<Vec<DiagnosticItem>> {
        let mut items = protocol::diagnostics(rel, values)?;
        if self.encoding != super::PositionEncoding::Utf16 && !items.is_empty() {
            let text = self.position_text(uri)?;
            for item in &mut items {
                item.column = self
                    .encoding
                    .to_utf16(&text, item.line - 1, item.column - 1)?
                    + 1;
            }
        }
        Some(items)
    }

    fn pull_diagnostics(
        &self,
        uri: &str,
        rel: &str,
        timeout: Duration,
    ) -> Option<Vec<DiagnosticItem>> {
        let start = Instant::now();
        let remaining = || timeout.saturating_sub(start.elapsed());
        let key = DocKey::from_uri(uri);
        let mut delays = [25, 50, 100, 200].into_iter();
        loop {
            let epoch = self.rpc.pull_refresh_epoch.load(Ordering::Acquire);
            let mut params = json!({"textDocument":{"uri":uri}});
            if let Some(id) = &self.diagnostic_identifier {
                params["identifier"] = Value::String(id.clone());
            }
            if let Some(old) = self
                .pull_cache
                .lock()
                .ok()?
                .get(&key)
                .filter(|old| old.refresh_epoch == epoch)
            {
                params["previousResultId"] = Value::String(old.result_id.clone());
            }
            let response =
                self.request_outcome("textDocument/diagnostic", params.clone(), remaining())?;
            let result = match response {
                Ok(result) => result,
                Err(err)
                    if (err["code"] == -32801 || err["code"] == -32802)
                        && err["data"]["retriggerRequest"] != false =>
                {
                    let delay = Duration::from_millis(delays.next()?);
                    if delay >= remaining() {
                        return None;
                    }
                    thread::sleep(delay);
                    continue;
                }
                Err(_) => return None,
            };
            let id = result["resultId"].as_str();
            match result["kind"].as_str()? {
                "full" => {
                    let items = self.diagnostic_items(uri, rel, &result["items"])?;
                    let mut cache = self.pull_cache.lock().ok()?;
                    if self.rpc.pull_refresh_epoch.load(Ordering::Acquire) == epoch {
                        if let Some(id) = id {
                            cache.insert(
                                key,
                                CachedPull {
                                    refresh_epoch: epoch,
                                    result_id: id.into(),
                                    items: items.clone(),
                                },
                            );
                        } else {
                            cache.remove(&key);
                        }
                    }
                    return Some(items);
                }
                "unchanged" => {
                    let mut cache = self.pull_cache.lock().ok()?;
                    let cached = cache.get_mut(&key)?;
                    if cached.refresh_epoch != epoch
                        || self.rpc.pull_refresh_epoch.load(Ordering::Acquire) != epoch
                        || params["previousResultId"] != cached.result_id
                    {
                        return None;
                    }
                    if let Some(id) = id {
                        cached.result_id = id.into();
                    }
                    let mut items = cached.items.clone();
                    for item in &mut items {
                        item.path = rel.into();
                    }
                    return Some(items);
                }
                _ => return None,
            }
        }
    }
}

/// A synchronization handle. Only a pinned document stays reserved across a query.
pub struct Documents<'a> {
    client: &'a LspClient,
    start: Instant,
    timeout: Duration,
}

impl<'a> Documents<'a> {
    fn remaining(&self) -> Duration {
        self.timeout.saturating_sub(self.start.elapsed())
    }

    fn available(&self, key: &DocKey, text: &str) -> Option<MutexGuard<'a, DocTable>> {
        let table = self.client.open_docs.lock().ok()?;
        let (table, wait) = self
            .client
            .docs_ready
            .wait_timeout_while(table, self.remaining(), |table| {
                if let Some(doc) = table.docs.get(key) {
                    table.in_flight.contains_key(key) && &*doc.content != text
                } else {
                    table.in_flight.len() >= self.client.max_open_docs
                }
            })
            .ok()?;
        (!wait.timed_out()).then_some(table)
    }

    /// Publish full document text and return its version and diagnostics sequence.
    pub fn sync(&mut self, uri: &str, language: &str, text: &str) -> Option<(u64, u64)> {
        self.sync_with_saved(uri, language, text, true)
    }

    /// Set `saved` only for text known to be on disk.
    pub fn sync_with_saved(
        &mut self,
        uri: &str,
        language: &str,
        text: &str,
        saved: bool,
    ) -> Option<(u64, u64)> {
        let mut table = self.available(&DocKey::from_uri(uri), text)?;
        self.sync_locked(&mut table, uri, language, text, saved)
    }

    pub(crate) fn sync_disk(
        &self,
        uri: &str,
        language: &str,
        text: &str,
    ) -> Option<(DocPin<'a>, u64, u64)> {
        let key = DocKey::from_uri(uri);
        let mut table = self.available(&key, text)?;
        let (version, seq) = self.sync_locked(&mut table, uri, language, text, true)?;
        *table.in_flight.entry(key.clone()).or_default() += 1;
        Some((
            DocPin {
                client: self.client,
                key,
            },
            version,
            seq,
        ))
    }

    pub(crate) fn sync_batch(&self, files: &mut [(String, String, &str)]) -> usize {
        files.sort_by(|a, b| a.0.cmp(&b.0));
        let Ok(table) = self.client.open_docs.lock() else {
            return 0;
        };
        let blocked = |table: &mut DocTable| {
            files.iter().any(|(uri, _, text)| {
                let key = DocKey::from_uri(uri);
                match table.docs.get(&key) {
                    Some(doc) => table.in_flight.contains_key(&key) && &*doc.content != *text,
                    None => table.in_flight.len() >= self.client.max_open_docs,
                }
            })
        };
        let Ok((mut table, wait)) =
            self.client
                .docs_ready
                .wait_timeout_while(table, self.remaining(), blocked)
        else {
            return 0;
        };
        if wait.timed_out() {
            return 0;
        }
        let mut keys = Vec::new();
        let mut changed = false;
        for (uri, language, text) in files {
            let key = DocKey::from_uri(uri);
            let previous = table.docs.get(&key).map(|d| d.version);
            if self.remaining().is_zero() {
                break;
            }
            let Some((version, _)) = self.sync_locked(&mut table, uri, language, text, false)
            else {
                break;
            };
            changed |= previous != Some(version);
            keys.push(key);
        }
        // A change to one file invalidates publications for unchanged peers too.
        if changed && keys.len() > 1 {
            let end = self.client.rpc.push.sequence();
            for key in &keys {
                if let Some(doc) = table.docs.get_mut(key) {
                    doc.batch_sync_seq = end;
                }
            }
        }
        keys.len()
    }

    fn sync_locked(
        &self,
        table: &mut DocTable,
        uri: &str,
        language: &str,
        text: &str,
        saved: bool,
    ) -> Option<(u64, u64)> {
        let key = DocKey::from_uri(uri);
        let used = self.client.doc_seq.fetch_add(1, Ordering::Relaxed);
        if let Some(doc) = table.docs.get_mut(&key)
            && &*doc.content == text
        {
            if saved && !doc.saved {
                let seq = self.client.rpc.push.sequence();
                self.client.notify(
                    "textDocument/didSave",
                    json!({"textDocument":{"uri":doc.uri}}),
                )?;
                doc.saved = true;
                doc.batch_sync_seq = seq;
            }
            doc.last_used_seq = used;
            return Some((doc.version, doc.batch_sync_seq));
        }
        let (version, uri) = table.docs.get(&key).map_or((1, uri.to_owned()), |doc| {
            (doc.version + 1, doc.uri.clone())
        });
        let msg = if version == 1 {
            json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{
                "textDocument":{"uri":uri,"languageId":language,"version":version,"text":text}}})
        } else {
            json!({"jsonrpc":"2.0","method":"textDocument/didChange","params":{
                "textDocument":{"uri":uri,"version":version},"contentChanges":[{"text":text}]}})
        };
        let save = (saved && version != 1).then(|| {
            json!({"jsonrpc":"2.0","method":"textDocument/didSave","params":{"textDocument":{"uri":uri}}})
        });
        if !protocol::frame_fits(&msg) || save.as_ref().is_some_and(|v| !protocol::frame_fits(v)) {
            return None;
        }

        if version == 1 && table.docs.len() >= self.client.max_open_docs {
            let oldest = table
                .docs
                .iter()
                .filter(|(k, _)| !table.in_flight.contains_key(k))
                .min_by_key(|(_, doc)| doc.last_used_seq)?
                .0
                .clone();
            self.client.close_locked(table, &oldest)?;
        }
        let seq = self.client.rpc.push.watch(&uri);
        self.client.send(msg)?;
        if let Some(save) = save {
            self.client.send(save)?;
        }
        table.docs.insert(
            key,
            Document {
                uri,
                last_used_seq: used,
                version,
                content: text.into(),
                saved,
                batch_sync_seq: seq,
            },
        );
        Some((version, seq))
    }
}
