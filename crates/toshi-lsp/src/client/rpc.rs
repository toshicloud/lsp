//! Request matching, server notifications and the shared writer queue.
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use crate::protocol::PushDiagnostics;
use serde_json::{Value, json};

use super::LspClient;

type JsonRpcOutcome = Result<Value, Value>;

#[derive(Default)]
pub(super) struct Rpc {
    out: Mutex<Option<mpsc::SyncSender<Value>>>,
    pending: Mutex<HashMap<u64, mpsc::Sender<JsonRpcOutcome>>>,
    next_id: AtomicU64,
    pub(super) push: PushDiagnostics,
    closed: AtomicBool,
    settings: Option<(&'static str, Value)>,
    restrict_python: bool,
    pub(super) progress: Mutex<HashSet<Value>>,
    pub(super) settled: Condvar,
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
    pub(super) fn new(
        out: mpsc::SyncSender<Value>,
        restrict_python: bool,
        settings: Option<(&'static str, Value)>,
    ) -> Self {
        Self {
            out: Mutex::new(Some(out)),
            next_id: AtomicU64::new(1),
            restrict_python,
            settings,
            ..Self::default()
        }
    }

    pub(super) fn closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        // The reader and client share the only sender. Disconnect even if
        // the reader is still blocked on a pipe inherited by a descendant.
        self.out
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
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
        let section = item["section"].as_str();
        if let Some((name, settings)) = &self.settings
            && section == Some(*name)
        {
            return settings.clone();
        }
        match section {
            Some("python") if self.restrict_python => json!({"pythonPath":""}),
            Some("pyright" | "basedpyright") if self.restrict_python => json!({}),
            _ => Value::Null,
        }
    }

    pub(super) fn route(&self, mut msg: Value) -> Option<Value> {
        if msg["jsonrpc"] != "2.0" {
            return None;
        }
        if let Some(method) = msg["method"].as_str() {
            if let Some(id) = msg.get("id").filter(|id| !id.is_null()) {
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

    pub(super) fn send(&self, msg: Value) -> Option<()> {
        let sent = self.out.lock().ok()?.as_ref()?.try_send(msg);
        if sent.is_err() {
            self.close();
            return None;
        }
        Some(())
    }
}

impl LspClient {
    pub(super) fn send(&self, msg: Value) -> Option<()> {
        self.rpc.send(msg)
    }

    pub(super) fn notify(&self, method: &str, params: Value) -> Option<()> {
        self.send(json!({"jsonrpc":"2.0","method":method,"params":params}))
    }

    pub(crate) fn request(&self, method: &str, params: Value, timeout: Duration) -> Option<Value> {
        self.request_outcome(method, params, timeout)?.ok()
    }

    pub(super) fn request_outcome(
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
        if timeout.is_zero() || self.rpc.closed() {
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
}
