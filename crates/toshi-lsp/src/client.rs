//! One stdio server. No I/O thread owns the client (and therefore the child).
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::{DiagnosticItem, LspCallEdge};
use serde_json::{Value, json};

use super::detect::ServerSpec;
use super::protocol::{self, DocKey, PushDiagnostics, path_to_file_uri, read_frame, write_frame};

pub(super) const CALL_HIERARCHY_TIMEOUT: Duration = Duration::from_millis(500);
type JsonRpcOutcome = Result<Value, Value>;
const DEFAULT_MAX_OPEN_DOCS: usize = 64;

use crate::hardening::{
    checked_options_with_rustc, is_pyright, is_rust_analyzer, kill_process_group,
    scrubbed_env_for_spec, spawn_isolated,
};
#[cfg(test)]
pub(super) use crate::hardening::{initialization_options, scrubbed_env};

#[derive(Default)]
struct Rpc {
    pending: Mutex<HashMap<u64, mpsc::Sender<JsonRpcOutcome>>>,
    next_id: AtomicU64,
    push: PushDiagnostics,
    closed: AtomicBool,
    rust_analyzer_config: Option<Value>,
    restrict_python: bool,
    progress: Mutex<HashSet<Value>>,
    settled: Condvar,
}

struct Pending<'a>(&'a Rpc, u64);

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.1);
    }
}

impl Rpc {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.push.close();
        self.progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.settled.notify_all();
    }

    fn progress(&self, params: &Value) {
        let token = &params["token"];
        if !token.is_string() && !token.is_number() {
            return;
        }
        let mut active = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        match params["value"]["kind"].as_str() {
            Some("begin") => {
                active.insert(token.clone());
            }
            Some("end") => {
                active.remove(token);
                self.settled.notify_all();
            }
            _ => {}
        }
    }

    fn configuration(&self, item: &Value) -> Value {
        match item["section"].as_str() {
            Some("rust-analyzer") => self.rust_analyzer_config.clone().unwrap_or_default(),
            Some("python") if self.restrict_python => json!({"pythonPath":""}),
            Some("pyright" | "basedpyright") if self.restrict_python => json!({}),
            _ => Value::Null,
        }
    }

    fn route(&self, mut msg: Value) -> Option<Value> {
        if msg["jsonrpc"] != "2.0" {
            return None;
        }
        if let Some(method) = msg["method"].as_str() {
            if let Some(id) = msg.get("id") {
                let result = if method == "workspace/configuration" {
                    let items = msg["params"]["items"]
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    Value::Array(items.iter().map(|item| self.configuration(item)).collect())
                } else if method == "workspace/applyEdit" {
                    json!({"applied":false})
                } else {
                    Value::Null
                };
                return Some(json!({"jsonrpc":"2.0", "id":id, "result":result}));
            }
            if method == "textDocument/publishDiagnostics" {
                self.push.publish(msg["params"].take());
            } else if method == "$/progress" {
                self.progress(&msg["params"]);
            }
        } else if let Some(id) = msg["id"].as_u64()
            && let Some(tx) = self.pending.lock().ok()?.remove(&id)
        {
            let result = if msg.get("result").is_some() && msg.get("error").is_none() {
                Ok(msg["result"].take())
            } else {
                Err(msg["error"].take())
            };
            let _ = tx.send(result);
        }
        None
    }
}

fn drain_stderr(mut stderr: impl Read) {
    let mut tail = VecDeque::new();
    let mut lines = 0;
    let mut buf = [0; 4096];
    while let Ok(size) = stderr.read(&mut buf) {
        if size == 0 {
            break;
        }
        for &byte in &buf[..size] {
            tail.push_back(byte);
            lines += usize::from(byte == b'\n');
            while tail.len() > 8192 || lines + usize::from(byte != b'\n') > 32 {
                lines -= usize::from(tail.pop_front() == Some(b'\n'));
            }
        }
    }
}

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

struct ManagedChild {
    child: Child,
    reaped: bool,
}

impl ManagedChild {
    fn running(&mut self) -> bool {
        if self.reaped {
            return false;
        }
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) => {
                self.reaped = true;
                false
            }
            Err(_) => false,
        }
    }
}

pub struct LspClient {
    root: PathBuf,
    child: Mutex<Option<ManagedChild>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    active: Arc<(Mutex<usize>, Condvar)>,
    out: mpsc::SyncSender<Value>,
    stdin_closed: Mutex<mpsc::Receiver<()>>,
    rpc: Arc<Rpc>,
    pull: bool,
    hierarchy: bool,
    pub(super) definition: bool,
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

struct IoGuard(Arc<(Mutex<usize>, Condvar)>);

impl Drop for IoGuard {
    fn drop(&mut self) {
        let (count, done) = &*self.0;
        *count.lock().unwrap_or_else(PoisonError::into_inner) -= 1;
        done.notify_all();
    }
}

fn spawn_io_thread(
    active: &Arc<(Mutex<usize>, Condvar)>,
    name: &str,
    run: impl FnOnce() + Send + 'static,
) -> io::Result<JoinHandle<()>> {
    *active.0.lock().unwrap_or_else(PoisonError::into_inner) += 1;
    let guard = IoGuard(active.clone());
    thread::Builder::new().name(name.into()).spawn(move || {
        let _guard = guard;
        run();
    })
}

impl LspClient {
    pub fn spawn(root: &Path, spec: &ServerSpec, timeout: Duration) -> io::Result<Self> {
        Self::spawn_for_root(root, spec, timeout, false)
    }

    pub(crate) fn spawn_for_root(
        root: &Path,
        spec: &ServerSpec,
        timeout: Duration,
        trusted: bool,
    ) -> io::Result<Self> {
        Self::spawn_with_security_root(root, root, spec, timeout, trusted)
    }

    pub(crate) fn spawn_with_security_root(
        root: &Path,
        security_root: &Path,
        spec: &ServerSpec,
        timeout: Duration,
        trusted: bool,
    ) -> io::Result<Self> {
        let start = Instant::now();
        let env = scrubbed_env_for_spec(security_root, spec, std::env::vars_os());
        // Check the actual pin going to the child, not a second PATH lookup.
        let init_options = checked_options_with_rustc(root, security_root, spec, trusted, || {
            env.iter().any(|(key, _)| key == "RUSTC")
        })
        .map_err(io::Error::other)?;
        let mut cmd = Command::new(&spec.command);
        cmd.args(&spec.args)
            .current_dir(root)
            .env_clear()
            .envs(env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = spawn_isolated(cmd)?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
        let stderr = child.stderr.take().expect("piped stderr");
        // Writes never run on the caller or stdout reader: a stalled pipe cannot defeat a deadline.
        let (out, rx) = mpsc::sync_channel(128);
        let (closed_tx, closed_rx) = mpsc::channel();
        let rpc = Arc::new(Rpc {
            restrict_python: !trusted && is_pyright(spec),
            rust_analyzer_config: is_rust_analyzer(spec)
                .then(|| init_options.clone())
                .flatten(),
            ..Rpc::default()
        });
        let mut client = Self {
            root: root.into(),
            child: Mutex::new(Some(ManagedChild {
                child,
                reaped: false,
            })),
            threads: Mutex::default(),
            active: Arc::default(),
            out: out.clone(),
            stdin_closed: Mutex::new(closed_rx),
            rpc,
            pull: false,
            hierarchy: false,
            definition: false,
            references: false,
            hover: false,
            document_symbol: false,
            settle: Duration::from_millis(spec.debounce_ms),
            open_docs: Mutex::new(Some(HashMap::new())),
            pull_cache: Mutex::default(),
            max_open_docs: DEFAULT_MAX_OPEN_DOCS,
            doc_seq: AtomicU64::default(),
            docs_ready: Condvar::new(),
        };
        let threads = client
            .threads
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let active = &client.active;
        threads.push(spawn_io_thread(active, "toshi-lsp-stderr", move || {
            drain_stderr(stderr)
        })?);
        let rpc = client.rpc.clone();
        threads.push(spawn_io_thread(active, "toshi-lsp-write", move || {
            while let Ok(msg) = rx.recv() {
                if write_frame(&mut stdin, &msg).is_err() || msg["method"] == "exit" {
                    break;
                }
                if rpc.closed.load(Ordering::Acquire) {
                    break;
                }
            }
            drop(stdin);
            let _ = closed_tx.send(());
            rpc.close();
        })?);
        let rpc = client.rpc.clone();
        threads.push(spawn_io_thread(active, "toshi-lsp-read", move || {
            while let Ok(Some(msg)) = read_frame(&mut stdout) {
                if let Some(reply) = rpc.route(msg)
                    && out.try_send(reply).is_err()
                {
                    break;
                }
            }
            rpc.close();
        })?);
        let mut params = json!({
            "processId":std::process::id(), "rootUri":path_to_file_uri(root),
            "capabilities":{
                "window":{"workDoneProgress":true},
                "workspace":{"configuration":true},
                "textDocument":{"diagnostic":{}, "publishDiagnostics":{"versionSupport":true},
                    "definition":{"linkSupport":true}, "references":{},
                    "hover":{"contentFormat":["markdown","plaintext"]},
                    "documentSymbol":{"hierarchicalDocumentSymbolSupport":true},
                    "callHierarchy":{}, "synchronization":{"didSave":true}}
            }
        });
        if let Some(opts) = init_options {
            params["initializationOptions"] = opts;
        }
        let result = client
            .request(
                "initialize",
                params,
                timeout.saturating_sub(start.elapsed()),
            )
            .ok_or_else(|| io::Error::other("LSP initialize failed"))?;
        let caps = result["capabilities"]
            .as_object()
            .ok_or_else(|| io::Error::other("missing LSP capabilities"))?;
        let advertised = |name| caps.get(name).is_some_and(|v| v.is_object() || v == true);
        client.pull = advertised("diagnosticProvider");
        client.hierarchy = advertised("callHierarchyProvider");
        client.definition = advertised("definitionProvider");
        client.references = advertised("referencesProvider");
        client.hover = advertised("hoverProvider");
        client.document_symbol = advertised("documentSymbolProvider");
        client
            .notify("initialized", json!({}))
            .ok_or_else(|| io::Error::other("LSP closed"))?;
        Ok(client)
    }

    fn send(&self, msg: Value) -> Option<()> {
        if self.out.try_send(msg).is_err() {
            self.rpc.close();
            return None;
        }
        Some(())
    }

    fn notify(&self, method: &str, params: Value) -> Option<()> {
        self.send(json!({"jsonrpc":"2.0","method":method,"params":params}))
    }

    pub(super) fn request(&self, method: &str, params: Value, timeout: Duration) -> Option<Value> {
        self.request_outcome(method, params, timeout)?.ok()
    }

    fn request_outcome(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Option<JsonRpcOutcome> {
        let start = Instant::now();
        let id = self.rpc.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.rpc.pending.lock().ok()?.insert(id, tx);
        let _pending = Pending(&self.rpc, id);
        if timeout.is_zero() || self.rpc.closed.load(Ordering::Acquire) {
            return None;
        }
        self.send(json!({"jsonrpc":"2.0","method":method,"params":params,"id":id}))?;
        match rx.recv_timeout(timeout.saturating_sub(start.elapsed())) {
            Ok(result) => Some(result),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = self.notify("$/cancelRequest", json!({"id":id}));
                None
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => None,
        }
    }

    pub fn alive(&self) -> bool {
        self.child
            .lock()
            .is_ok_and(|mut slot| slot.as_mut().is_some_and(ManagedChild::running))
            && !self.rpc.closed.load(Ordering::Acquire)
    }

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
        let mut edges = Vec::new();
        if !self.hierarchy {
            if !self.references || remaining().is_zero() {
                return edges;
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
            let Some(callee) = protocol::confined_item(canon_root, &item) else {
                continue;
            };
            let Some(Value::Array(calls)) = self.request(
                "callHierarchy/incomingCalls",
                json!({"item":item}),
                remaining(),
            ) else {
                continue;
            };
            for call in calls {
                if remaining().is_zero() {
                    return edges;
                }
                if let Some(edge) = protocol::call_edge(canon_root, &item, &callee, &call) {
                    edges.push(edge);
                }
            }
        }
        edges
    }

    #[cfg(test)]
    pub(crate) fn child_pid(&self) -> Option<u32> {
        self.child.lock().ok()?.as_ref().map(|m| m.child.id())
    }

    #[cfg(test)]
    pub(crate) fn reaped(&self) -> bool {
        self.child
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|m| m.reaped)
    }

    pub(crate) fn send_exit(&self) {
        if self.notify("exit", Value::Null).is_some() {
            let _ = self
                .stdin_closed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .recv_timeout(Duration::from_millis(30));
        }
    }

    pub fn shutdown(&self) {
        let Some(mut child) = self
            .child
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return;
        };
        let _ = self.request("shutdown", Value::Null, Duration::from_millis(300));
        self.send_exit();
        self.rpc.close();
        // Only an unreaped leader reserves the process group ID.
        if !child.reaped {
            kill_process_group(&child.child);
            let _ = child.child.kill();
            let _ = child.child.wait();
            child.reaped = true;
        }
        // Descendants may keep a pipe open after the direct child has been reaped.
        let (count, done) = &*self.active;
        let count = count.lock().unwrap_or_else(PoisonError::into_inner);
        let (count, _) = done
            .wait_timeout_while(count, Duration::from_millis(200), |n| *n != 0)
            .unwrap_or_else(PoisonError::into_inner);
        drop(count);
        for thread in self
            .threads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            if thread.is_finished() {
                let _ = thread.join();
            }
        }
    }
}

impl Drop for LspClient {
    fn drop(&mut self) {
        self.shutdown();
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
