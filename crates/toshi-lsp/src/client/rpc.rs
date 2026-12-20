//! Request matching, server notifications and the shared writer queue.
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use crate::protocol::PushDiagnostics;
use serde_json::{Value, json};

use super::LspClient;

const MAX_PROGRESS_TOKENS: usize = 256;
const PROGRESS_TTL: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Readiness {
    progress: HashMap<Value, Instant>,
    status: Option<ServerStatus>,
}

struct ServerStatus {
    health: String,
    quiescent: bool,
}

impl Readiness {
    fn prune(&mut self) {
        self.progress
            .retain(|_, since| since.elapsed() < PROGRESS_TTL);
    }

    fn busy(&mut self) -> bool {
        self.prune();
        !self.progress.is_empty()
            || self
                .status
                .as_ref()
                .is_some_and(|s| !s.quiescent && s.health != "error")
    }
}

type JsonRpcOutcome = Result<Value, Value>;

#[derive(Default)]
pub(super) struct Rpc {
    out: Mutex<Option<mpsc::SyncSender<Value>>>,
    pending: Mutex<HashMap<u64, mpsc::Sender<JsonRpcOutcome>>>,
    next_id: AtomicU64,
    pub(super) push: PushDiagnostics,
    closed: AtomicBool,
    pub(super) pull_refresh_epoch: AtomicU64,
    config_sections: BTreeMap<String, Value>,
    readiness: Mutex<Readiness>,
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
    pub(super) fn new(
        out: mpsc::SyncSender<Value>,
        config_sections: BTreeMap<String, Value>,
    ) -> Self {
        Self {
            out: Mutex::new(Some(out)),
            next_id: AtomicU64::new(1),
            config_sections,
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
        *self
            .readiness
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Readiness::default();
        self.settled.notify_all();
    }

    fn progress(&self, params: &Value) {
        let token = &params["token"];
        if !token.is_string() && !token.is_number() {
            return;
        }
        let mut state = self
            .readiness
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match params["value"]["kind"].as_str() {
            Some("begin") => {
                state.prune();
                if state.progress.len() < MAX_PROGRESS_TOKENS {
                    state
                        .progress
                        .entry(token.clone())
                        .or_insert_with(Instant::now);
                }
            }
            Some("end") => {
                state.progress.remove(token);
                self.settled.notify_all();
            }
            _ => {}
        }
    }

    fn server_status(&self, params: &Value) {
        let Some(quiescent) = params["quiescent"].as_bool() else {
            return;
        };
        let health = params["health"].as_str().unwrap_or_default();
        let mut state = self
            .readiness
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.status = Some(ServerStatus {
            health: health.into(),
            quiescent,
        });
        self.settled.notify_all();
    }

    pub(super) fn wait_settled(&self, timeout: Duration) {
        let budget = (timeout / 2).min(Duration::from_millis(250));
        let state = self
            .readiness
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        drop(
            self.settled
                .wait_timeout_while(state, budget, Readiness::busy)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    fn configuration(&self, item: &Value) -> Value {
        let Some(section) = item["section"].as_str() else {
            return Value::Null;
        };
        if let Some(value) = self.config_sections.get(section) {
            return value.clone();
        }
        let mut parts = section.split('.');
        parts
            .next()
            .and_then(|name| self.config_sections.get(name))
            .and_then(|value| parts.try_fold(value, |v, key| v.get(key)))
            .cloned()
            .unwrap_or_default()
    }

    pub(super) fn route(&self, mut msg: Value) -> Option<()> {
        if msg["jsonrpc"] != "2.0" {
            return Some(());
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
                self.send(json!({"jsonrpc":"2.0", "id":id, "result":result}))?;
                // Never wait on a query's cache lock from the reader thread.
                if method == "workspace/diagnostic/refresh" {
                    self.pull_refresh_epoch.fetch_add(1, Ordering::Release);
                }
                return Some(());
            }
            if method == "textDocument/publishDiagnostics" {
                self.push.publish(msg["params"].take());
            } else if method == "$/progress" {
                self.progress(&msg["params"]);
            } else if method == "experimental/serverStatus" {
                self.server_status(&msg["params"]);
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
        Some(())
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
        let start = Instant::now();
        let mut params = params;
        self.encode_position(&mut params)?;
        let uri = params["textDocument"]["uri"].as_str().map(str::to_owned);
        let mut result = self
            .request_outcome(method, params, timeout.checked_sub(start.elapsed())?)?
            .ok()?;
        self.decode_ranges(method, uri.as_deref(), &mut result, start, timeout)?;
        Some(result)
    }

    pub(super) fn request_outcome(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Option<JsonRpcOutcome> {
        self.request_cancellable(method, params, timeout, None)
    }

    pub(super) fn request_cancellable(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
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
        loop {
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() || cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                let _ = self.notify("$/cancelRequest", json!({"id":id}));
                return None;
            }
            let wait = if cancel.is_some() {
                left.min(Duration::from_millis(25))
            } else {
                left
            };
            match rx.recv_timeout(wait) {
                Ok(result) => return Some(result),
                Err(mpsc::RecvTimeoutError::Disconnected) => return None,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_is_bounded_and_expires_without_end() {
        let rpc = Rpc::default();
        for token in 0..=MAX_PROGRESS_TOKENS {
            rpc.progress(&json!({"token":token, "value":{"kind":"begin"}}));
        }
        let mut state = rpc.readiness.lock().unwrap();
        assert_eq!(state.progress.len(), MAX_PROGRESS_TOKENS);
        for since in state.progress.values_mut() {
            *since -= PROGRESS_TTL;
        }
        assert!(!state.busy());
    }
}
