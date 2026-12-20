//! One stdio server. No I/O thread owns the client (and therefore the child).
mod diagnostics;
mod positions;
mod process;
mod rpc;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::protocol::{self, DocKey};
use crate::{LspCallEdge, LspError};
use serde_json::{Value, json};

use process::ManagedChild;
use rpc::Rpc;

pub(super) const CALL_HIERARCHY_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_MAX_OPEN_DOCS: usize = 64;

#[cfg(test)]
pub(super) use crate::hardening::{initialization_options, scrubbed_env};

pub(crate) use diagnostics::DocPin;
pub use diagnostics::Documents;
use diagnostics::{CachedPull, DocTable};
pub use positions::PositionEncoding;

/// One initialized language server and its synchronized documents.
pub struct LspClient {
    root: PathBuf,
    child: Mutex<Option<ManagedChild>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    active: Arc<(Mutex<usize>, Condvar)>,
    stdin_closed: Mutex<mpsc::Receiver<()>>,
    rpc: Arc<Rpc>,
    pull: bool,
    diagnostic_identifier: Option<String>,
    encoding: PositionEncoding,
    hierarchy: bool,
    pub(super) definition: bool,
    pub(super) type_definition: bool,
    pub(super) implementation: bool,
    pub(super) workspace_symbol: bool,
    pub(super) references: bool,
    pub(super) hover: bool,
    pub(super) document_symbol: bool,
    settle: Duration,
    open_docs: Mutex<DocTable>,
    pull_cache: Mutex<HashMap<DocKey, CachedPull>>,
    pub(crate) max_open_docs: usize,
    doc_seq: AtomicU64,
    docs_ready: Condvar,
}

impl LspClient {
    pub(crate) fn request_list(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Vec<Value>, LspError> {
        match self.request(method, params, timeout) {
            Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => Ok(items),
            _ => Err(LspError::RequestFailed),
        }
    }

    /// Find incoming calls, falling back to filtered references.
    pub fn incoming_call_edges(
        &self,
        canon_root: &Path,
        uri: &str,
        line: usize,
        character: usize,
        timeout: Duration,
    ) -> Result<Vec<LspCallEdge>, LspError> {
        let start = Instant::now();
        let remaining = || {
            timeout
                .min(CALL_HIERARCHY_TIMEOUT)
                .saturating_sub(start.elapsed())
        };
        if !self.hierarchy {
            if !self.references {
                return Err(LspError::UnsupportedCapability);
            }
            let name = self
                .open_text(uri)
                .and_then(|text| super::semantic::identifier(&text, line, character));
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

    /// Find outgoing calls using the server's call hierarchy.
    pub fn outgoing_call_edges(
        &self,
        canon_root: &Path,
        uri: &str,
        line: usize,
        character: usize,
        timeout: Duration,
    ) -> Result<Vec<LspCallEdge>, LspError> {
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
    ) -> Result<Vec<LspCallEdge>, LspError> {
        let start = Instant::now();
        let remaining = || timeout.saturating_sub(start.elapsed());
        let mut edges = Vec::new();
        if !self.hierarchy {
            return Err(LspError::UnsupportedCapability);
        }
        let params =
            json!({"textDocument":{"uri":uri},"position":{"line":line,"character":character}});
        let items = self.request_list("textDocument/prepareCallHierarchy", params, remaining())?;
        for item in items {
            if remaining().is_zero() {
                return Err(LspError::Timeout);
            }
            let Some(path) = protocol::confined_item(canon_root, &item) else {
                continue;
            };
            let calls = self.request_list(method, json!({"item":item}), remaining())?;
            for call in calls {
                if remaining().is_zero() {
                    return Err(LspError::Timeout);
                }
                if let Some(edge) = parse(canon_root, &item, &path, &call) {
                    edges.push(edge);
                    if edges.len() == crate::MAX_LSP_QUERY_ITEMS {
                        return Ok(edges);
                    }
                }
            }
        }
        Ok(edges)
    }
}
