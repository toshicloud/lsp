//! One stdio server. No I/O thread owns the client (and therefore the child).
mod process;
mod rpc;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::protocol::{self, DocKey};
use crate::{DiagnosticItem, LspCallEdge};
use serde_json::{Value, json};

use process::ManagedChild;
use rpc::Rpc;

pub(super) const CALL_HIERARCHY_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_MAX_OPEN_DOCS: usize = 64;

#[cfg(test)]
pub(super) use crate::hardening::{initialization_options, scrubbed_env};

struct Document {
    uri: String,
    last_used_seq: u64,
    version: u64,
    content: String,
    batch_sync_seq: u64,
}

struct CachedPull {
    result_id: String,
    items: Vec<DiagnosticItem>,
}

pub struct LspClient {
    root: PathBuf,
    child: Mutex<Option<ManagedChild>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    active: Arc<(Mutex<usize>, Condvar)>,
    stdin_closed: Mutex<mpsc::Receiver<()>>,
    rpc: Arc<Rpc>,
    pull: bool,
    hierarchy: bool,
    pub(super) definition: bool,
    pub(super) type_definition: bool,
    pub(super) implementation: bool,
    pub(super) workspace_symbol: bool,
    pub(super) references: bool,
    pub(super) hover: bool,
    pub(super) document_symbol: bool,
    settle: Duration,
    open_docs: Mutex<Option<HashMap<DocKey, Document>>>,
    pull_cache: Mutex<HashMap<DocKey, CachedPull>>,
    pub(crate) max_open_docs: usize,
    doc_seq: AtomicU64,
    docs_ready: Condvar,
}

impl LspClient {
    pub fn documents(&self, timeout: Duration) -> Option<Documents<'_>> {
        // Lease the map for the entire batch, leaving the mutex free for timed waiters.
        let (mut slot, _) = self
            .docs_ready
            .wait_timeout_while(self.open_docs.lock().ok()?, timeout, |slot| slot.is_none())
            .ok()?;
        Some(Documents {
            client: self,
            docs: slot.take()?,
        })
    }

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
        let active = self.rpc.progress.lock().ok()?;
        if !active.is_empty() {
            let budget = (remaining() / 2).min(Duration::from_millis(250));
            drop(
                self.rpc
                    .settled
                    .wait_timeout_while(active, budget, |a| !a.is_empty())
                    .ok()?,
            );
        } else {
            drop(active);
        }
        if !self.pull {
            let items =
                self.rpc
                    .push
                    .wait(uri, expected_version, seq_before, self.settle, remaining())?;
            return protocol::diagnostics(rel, &items);
        }
        let key = DocKey::from_uri(uri);
        let mut params = json!({"textDocument":{"uri":uri}});
        if let Some(old) = self.pull_cache.lock().ok()?.get(&key) {
            params["previousResultId"] = Value::String(old.result_id.clone());
        }
        let request =
            || self.request_outcome("textDocument/diagnostic", params.clone(), remaining());
        let result = match request()? {
            Ok(result) => result,
            Err(err)
                if err["code"] == -32801
                    || (err["code"] == -32802 && err["data"]["retriggerRequest"] != false) =>
            {
                thread::sleep((remaining() / 4).min(Duration::from_millis(25)));
                request()?.ok()?
            }
            Err(_) => return None,
        };
        let mut cache = self.pull_cache.lock().ok()?;
        let id = result["resultId"].as_str();
        match result["kind"].as_str()? {
            "full" => {
                let items = protocol::diagnostics(rel, &result["items"])?;
                if let Some(id) = id {
                    cache.insert(
                        key,
                        CachedPull {
                            result_id: id.into(),
                            items: items.clone(),
                        },
                    );
                } else {
                    cache.remove(&key);
                }
                Some(items)
            }
            "unchanged" => {
                let cached = cache.get_mut(&key)?;
                if let Some(id) = id {
                    cached.result_id = id.into();
                }
                let mut items = cached.items.clone();
                for item in &mut items {
                    item.path = rel.into();
                }
                Some(items)
            }
            _ => None,
        }
    }

    pub fn incoming_call_edges(
        &self,
        canon_root: &Path,
        uri: &str,
        line: usize,
        character: usize,
        timeout: Duration,
    ) -> Vec<LspCallEdge> {
        self.incoming_call_edges_with_docs(canon_root, uri, line, character, timeout, None)
    }

    pub(super) fn incoming_call_edges_with_docs(
        &self,
        canon_root: &Path,
        uri: &str,
        line: usize,
        character: usize,
        timeout: Duration,
        docs: Option<&Documents<'_>>,
    ) -> Vec<LspCallEdge> {
        let start = Instant::now();
        let remaining = || {
            timeout
                .min(CALL_HIERARCHY_TIMEOUT)
                .saturating_sub(start.elapsed())
        };
        if !self.hierarchy {
            if !self.references || remaining().is_zero() {
                return Vec::new();
            }
            // sync_disk leases the map out of open_docs. A standalone client may instead
            // read it in place, releasing the mutex before the references request.
            let key = DocKey::from_uri(uri);
            let symbol = |map: &HashMap<DocKey, Document>| {
                super::semantic::identifier(&map.get(&key)?.content, line, character)
            };
            let name = match docs {
                Some(lease) => symbol(&lease.docs),
                None => self
                    .open_docs
                    .lock()
                    .ok()
                    .and_then(|slot| symbol(slot.as_ref()?)),
            };
            return self.incoming_call_edges_via_references(
                canon_root,
                uri,
                line,
                character,
                name.unwrap_or_default(),
                remaining(),
            );
        }
        self.hierarchy_edges(
            canon_root,
            (uri, line, character),
            remaining(),
            "callHierarchy/incomingCalls",
            protocol::call_edge,
        )
    }

    pub fn outgoing_call_edges(
        &self,
        canon_root: &Path,
        uri: &str,
        line: usize,
        character: usize,
        timeout: Duration,
    ) -> Vec<LspCallEdge> {
        self.hierarchy_edges(
            canon_root,
            (uri, line, character),
            timeout.min(CALL_HIERARCHY_TIMEOUT),
            "callHierarchy/outgoingCalls",
            protocol::outgoing_edge,
        )
    }

    fn hierarchy_edges(
        &self,
        canon_root: &Path,
        (uri, line, character): (&str, usize, usize),
        timeout: Duration,
        method: &str,
        parse: impl Fn(&Path, &Value, &str, &Value) -> Option<LspCallEdge>,
    ) -> Vec<LspCallEdge> {
        let start = Instant::now();
        let remaining = || timeout.saturating_sub(start.elapsed());
        let mut edges = Vec::new();
        if !self.hierarchy || timeout.is_zero() {
            return edges;
        }
        let params =
            json!({"textDocument":{"uri":uri},"position":{"line":line,"character":character}});
        let Some(Value::Array(items)) =
            self.request("textDocument/prepareCallHierarchy", params, remaining())
        else {
            return edges;
        };
        for item in items {
            if remaining().is_zero() {
                break;
            }
            let Some(path) = protocol::confined_item(canon_root, &item) else {
                continue;
            };
            let Some(Value::Array(calls)) = self.request(method, json!({"item":item}), remaining())
            else {
                continue;
            };
            for call in calls {
                if remaining().is_zero() {
                    return edges;
                }
                if let Some(edge) = parse(canon_root, &item, &path, &call) {
                    edges.push(edge);
                    if edges.len() == crate::MAX_LSP_QUERY_ITEMS {
                        return edges;
                    }
                }
            }
        }
        edges
    }
}

/// Keep each batch contiguous, including the version/sequence fence used for its subsequent queries.
pub struct Documents<'a> {
    client: &'a LspClient,
    docs: HashMap<DocKey, Document>,
}

impl Drop for Documents<'_> {
    fn drop(&mut self) {
        let mut slot = self
            .client
            .open_docs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *slot = Some(std::mem::take(&mut self.docs));
        self.client.docs_ready.notify_one();
    }
}

impl Documents<'_> {
    pub fn sync(&mut self, uri: &str, language: &str, text: &str) -> Option<(u64, u64)> {
        let key = DocKey::from_uri(uri);
        let used = self.client.doc_seq.fetch_add(1, Ordering::Relaxed);
        let previous = self.docs.get_mut(&key);
        if let Some(doc) = &previous
            && doc.content == text
        {
            let result = (doc.version, doc.batch_sync_seq);
            previous?.last_used_seq = used;
            return Some(result);
        }
        let (version, uri) = previous.map_or((1, uri.to_owned()), |doc| {
            (doc.version + 1, doc.uri.clone())
        });
        let msg = if version == 1 {
            json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{
                "textDocument":{"uri":uri,"languageId":language,"version":version,"text":text}}})
        } else {
            json!({"jsonrpc":"2.0","method":"textDocument/didChange","params":{
                "textDocument":{"uri":uri,"version":version},"contentChanges":[{"text":text}]}})
        };
        let save = (version != 1).then(||json!({"jsonrpc":"2.0","method":"textDocument/didSave","params":{"textDocument":{"uri":uri}}}));
        if !protocol::frame_fits(&msg) || save.as_ref().is_some_and(|v| !protocol::frame_fits(v)) {
            return None;
        }
        if version == 1 && self.docs.len() >= self.client.max_open_docs {
            let oldest = self
                .docs
                .iter()
                .min_by_key(|(_, doc)| doc.last_used_seq)?
                .0
                .clone();
            let doc = self.docs.remove(&oldest)?;
            self.client.pull_cache.lock().ok()?.remove(&oldest);
            self.client.rpc.push.unwatch(&oldest);
            self.client.notify(
                "textDocument/didClose",
                json!({"textDocument":{"uri":doc.uri}}),
            )?;
        }
        let seq = self.client.rpc.push.watch(&uri);
        self.client.send(msg)?;
        if let Some(save) = save {
            self.client.send(save)?;
        }
        self.docs.insert(
            key,
            Document {
                uri,
                last_used_seq: used,
                version,
                content: text.into(),
                batch_sync_seq: seq,
            },
        );
        Some((version, seq))
    }
}
