//! Isolated server process and its three stdio workers.
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, BufReader, Read};
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::detect::ServerSpec;
use crate::hardening::{
    checked_options_with_rustc, configuration_section, is_pyright, kill_process_group,
    scrubbed_env_for_spec, spawn_isolated,
};
use crate::protocol::{path_to_file_uri, read_frame, write_frame};
use crate::sanitize_lsp_single_line;
use serde_json::{Value, json};

use super::{DEFAULT_MAX_OPEN_DOCS, LspClient, Rpc};

const STDERR_BYTES: usize = 8 * 1024;
type StderrTail = Arc<Mutex<VecDeque<u8>>>;

fn drain_stderr(mut stderr: impl Read, tail: StderrTail) {
    let mut buf = [0; 4096];
    while let Ok(size) = stderr.read(&mut buf) {
        if size == 0 {
            break;
        }
        let mut tail = tail.lock().unwrap_or_else(PoisonError::into_inner);
        let discard = (tail.len() + size).saturating_sub(STDERR_BYTES);
        tail.drain(..discard);
        tail.extend(&buf[..size]);
    }
}

pub(super) struct ManagedChild {
    pgid: u32,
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
    /// Start a standalone provider under untrusted workspace policy.
    pub fn spawn(root: &Path, spec: &ServerSpec, timeout: Duration) -> io::Result<Self> {
        Self::spawn_for_root(root, spec, timeout, false)
    }

    pub(crate) fn spawn_for_root(
        root: &Path,
        spec: &ServerSpec,
        timeout: Duration,
        trusted: bool,
    ) -> io::Result<Self> {
        Self::spawn_with_security_root(root, root, spec, timeout, trusted, None, None)
    }

    pub(crate) fn spawn_with_security_root(
        root: &Path,
        security_root: &Path,
        spec: &ServerSpec,
        timeout: Duration,
        trusted: bool,
        cancel: Option<&AtomicBool>,
        hook: Option<&dyn crate::SpawnHook>,
    ) -> io::Result<Self> {
        let start = Instant::now();
        let env = scrubbed_env_for_spec(security_root, spec, trusted, std::env::vars_os());
        // Check the actual pin going to the child, not a second PATH lookup.
        let init_options = checked_options_with_rustc(root, security_root, spec, trusted, || {
            env.iter().any(|(key, _)| key == "RUSTC")
        })
        .map_err(io::Error::other)?;
        let mut command = crate::CommandSpec {
            program: spec.command.clone().into(),
            args: spec.args.iter().map(Into::into).collect(),
            current_dir: root.to_owned(),
            env,
        };
        if let Some(hook) = hook {
            let ctx = crate::SpawnContext {
                root,
                security_root,
                server_id: &spec.id,
                language_id: &spec.language_id,
                trusted,
            };
            // A panicking callback must not strand the pending startup
            // and leave shutdown waiting forever for its completion.
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                hook.wrap(&ctx, &mut command)
            }))
            .map_err(|_| io::Error::other("server spawn hook panicked"))?
            .map_err(io::Error::other)?;
        }
        let mut cmd = command.into_command().map_err(io::Error::other)?;
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = spawn_isolated(cmd)?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
        let stderr = child.stderr.take().expect("piped stderr");
        // Writes never run on the caller or stdout reader: a stalled pipe cannot defeat a deadline.
        let (out, rx) = mpsc::sync_channel(128);
        let (closed_tx, closed_rx) = mpsc::channel();
        let mut sections = BTreeMap::new();
        if let Some(options) = &init_options {
            let section = configuration_section(spec).unwrap_or(&spec.id);
            sections.insert(section.to_owned(), options.clone());
        }
        if !trusted && is_pyright(spec) {
            sections.insert("python".into(), json!({"pythonPath":""}));
            sections.insert("pyright".into(), json!({}));
            sections.insert("basedpyright".into(), json!({}));
        }
        let rpc = Arc::new(Rpc::new(out, sections));
        let mut client = Self {
            root: root.into(),
            child: Mutex::new(Some(ManagedChild {
                pgid: child.id(),
                child,
                reaped: false,
            })),
            threads: Mutex::default(),
            active: Arc::default(),
            stdin_closed: Mutex::new(closed_rx),
            rpc,
            pull: false,
            diagnostic_identifier: None,
            encoding: Default::default(),
            hierarchy: false,
            definition: false,
            type_definition: false,
            implementation: false,
            workspace_symbol: false,
            references: false,
            hover: false,
            document_symbol: false,
            settle: Duration::from_millis(spec.debounce_ms),
            open_docs: Mutex::default(),
            pull_cache: Mutex::default(),
            max_open_docs: DEFAULT_MAX_OPEN_DOCS,
            doc_seq: AtomicU64::default(),
            docs_ready: Condvar::new(),
        };
        let tail = StderrTail::default();
        let stderr_tail = tail.clone();
        let start_server = || -> io::Result<()> {
            let threads = client
                .threads
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner);
            let active = &client.active;
            threads.push(spawn_io_thread(active, "toshi-lsp-stderr", move || {
                drain_stderr(stderr, stderr_tail)
            })?);
            let rpc = client.rpc.clone();
            threads.push(spawn_io_thread(active, "toshi-lsp-write", move || {
                while let Ok(msg) = rx.recv() {
                    if write_frame(&mut stdin, &msg).is_err() || msg["method"] == "exit" {
                        break;
                    }
                    if rpc.closed() {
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
                    if rpc.route(msg).is_none() {
                        break;
                    }
                }
                rpc.close();
            })?);
            client.initialize(
                init_options,
                timeout.saturating_sub(start.elapsed()),
                cancel,
            )
        };
        if let Err(error) = start_server() {
            // Let the stderr worker drain the pipe before taking the snapshot.
            client.shutdown();
            let mut tail = tail.lock().unwrap_or_else(PoisonError::into_inner);
            let text = sanitize_lsp_single_line(
                &String::from_utf8_lossy(tail.make_contiguous()),
                STDERR_BYTES,
            );
            if text.is_empty() {
                return Err(error);
            }
            return Err(io::Error::new(
                error.kind(),
                format!("{error}; stderr: {text}"),
            ));
        }
        Ok(client)
    }

    fn initialize(
        &mut self,
        init_options: Option<Value>,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> io::Result<()> {
        let root_uri = path_to_file_uri(&self.root);
        let name = self
            .root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("workspace");
        let mut params = json!({
            "processId":std::process::id(), "rootUri":root_uri,
            "workspaceFolders":[{"uri":root_uri,"name":name}],
            "capabilities":{
                "window":{"workDoneProgress":true},
                "workspace":{"configuration":true,"symbol":{},"workspaceFolders":true,"diagnostics":{"refreshSupport":true}},
                "general":{"positionEncodings":["utf-16","utf-8","utf-32"]},
                "experimental":{"serverStatusNotification":true},
                "textDocument":{"diagnostic":{}, "publishDiagnostics":{"versionSupport":true,"tagSupport":{"valueSet":[1,2]}},
                    "typeDefinition":{"linkSupport":true}, "implementation":{"linkSupport":true},
                    "definition":{"linkSupport":true}, "references":{},
                    "hover":{"contentFormat":["markdown","plaintext"]},
                    "documentSymbol":{"hierarchicalDocumentSymbolSupport":true},
                    "callHierarchy":{}, "synchronization":{"didSave":true}}
            }
        });
        if let Some(opts) = init_options {
            params["initializationOptions"] = opts;
        }
        let result = self
            .request_cancellable("initialize", params, timeout, cancel)
            .and_then(Result::ok)
            .ok_or_else(|| io::Error::other("LSP initialize failed"))?;
        let caps = result["capabilities"]
            .as_object()
            .ok_or_else(|| io::Error::other("missing LSP capabilities"))?;
        let advertised = |name| caps.get(name).is_some_and(|v| v.is_object() || v == true);
        self.pull = advertised("diagnosticProvider");
        self.diagnostic_identifier = caps
            .get("diagnosticProvider")
            .and_then(|provider| provider["identifier"].as_str())
            .map(str::to_owned);
        self.encoding =
            super::PositionEncoding::parse(caps.get("positionEncoding").and_then(Value::as_str));
        self.hierarchy = advertised("callHierarchyProvider");
        self.definition = advertised("definitionProvider");
        self.type_definition = advertised("typeDefinitionProvider");
        self.implementation = advertised("implementationProvider");
        self.workspace_symbol = advertised("workspaceSymbolProvider");
        self.references = advertised("referencesProvider");
        self.hover = advertised("hoverProvider");
        self.document_symbol = advertised("documentSymbolProvider");
        self.notify("initialized", json!({}))
            .ok_or_else(|| io::Error::other("LSP closed"))?;
        Ok(())
    }

    /// Check whether the language server is still running.
    pub fn alive(&self) -> bool {
        self.child
            .lock()
            .is_ok_and(|mut slot| slot.as_mut().is_some_and(ManagedChild::running))
            && !self.rpc.closed()
    }

    pub(crate) fn child_pid(&self) -> Option<u32> {
        self.child.lock().ok()?.as_ref().map(|m| m.pgid)
    }

    #[cfg(test)]
    pub(crate) fn reaped(&self) -> bool {
        self.child
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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

    /// Stop the client and reap its child process.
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
        // The isolated group can outlive its leader. Child retains its original
        // ID even after try_wait, which the platform helper uses as the PGID.
        debug_assert_eq!(child.child.id(), child.pgid);
        kill_process_group(&child.child);
        if !child.reaped {
            let _ = child.child.kill();
            let _ = child.child.wait();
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
