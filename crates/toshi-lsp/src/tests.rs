use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::{DISABLED_REASON, DiagnosticItem, LspBridge, LspConfig, LspDiagnosticsState as State};
use serde_json::json;

use super::detect::{ServerCatalog, parse_server_overrides};
use super::pool::{LspPoolConfig, WarmLspPool, resolve_confined_path};
use super::protocol::*;
use super::{is_falsy_env, is_truthy_env, parse_lsp_enabled_env};

const CALLER: &str = "a_caller.ts";
const CALLEE: &str = "z_callee.ts";
const WAIT: Duration = Duration::from_secs(2);

const MOCK: &str = r#"
import json, sys, time
from pathlib import Path
stdin = sys.stdin.buffer
docs = {}
pull = '--pull' in sys.argv
def read():
    headers = dict(line.decode().strip().split(': ',1) for line in iter(stdin.readline,b'\r\n'))
    return json.loads(stdin.read(int(headers['Content-Length'])))
def send(**msg):
    data = json.dumps(dict(jsonrpc='2.0', **msg)).encode()
    sys.stdout.buffer.write(b'Content-Length: %d\r\n\r\n'%len(data)+data)
def position(n):
    return dict(start=dict(line=n,character=2),end=dict(line=n,character=3))
def errors(uri):
    text = docs[uri]['text']
    items = [dict(range=position(n),message='type mismatch',severity=1,code='TS2322')
             for n,line in enumerate(text.splitlines()) if 'TYPE_ERROR' in line]
    other = Path('z_callee.ts').resolve().as_uri()
    if uri.endswith('a_caller.ts') and other in docs:
        if ('greet(x, y)' in text) != ('greet(x, y)' in docs[other]['text']):
            items.append(dict(range=position(0),severity=1,message='arity mismatch'))
    return items
def publish():
    for uri,doc in docs.items():
        send(method='textDocument/publishDiagnostics',
             params=dict(uri=uri,version=doc['version'],diagnostics=errors(uri)))
def item(path,name):
    return dict(name=name,uri=Path(path).resolve().as_uri(),kind=12,
                range=position(0),selectionRange=position(0))
while True:
    msg = read()
    method = msg['method']
    params = msg.get('params') or {}
    doc = params.get('textDocument',{})
    uri = doc.get('uri')
    result = None
    if method == 'initialize':
        with open('starts','a') as f: f.write('started\n')
        if '--crash' in sys.argv: sys.exit(1)
        if '--slow-init' in sys.argv: time.sleep(.25)
        send(id='cfg',method='workspace/configuration',params=dict(items=[{},{}]))
        assert read()['result'] == [None,None]
        send(id=87,method='client/registerCapability',params={})
        assert read()['result'] is None
        result = dict(capabilities=dict(callHierarchyProvider=True,diagnosticProvider=pull))
    elif method == 'initialized': continue
    elif method == 'textDocument/didOpen':
        assert doc['version'] == 1 and doc['languageId'] == 'typescript'
        docs[uri] = doc
        if not pull: publish()
    elif method == 'textDocument/didChange':
        assert doc['version'] == docs[uri]['version']+1
        doc['text'] = params['contentChanges'][0]['text']
        docs[uri] = doc
        if not pull:
            send(method='textDocument/publishDiagnostics',
                 params=dict(uri=uri,version=doc['version']-1,diagnostics=[]))
    elif method == 'textDocument/didSave':
        if not pull: publish()
    elif method == 'textDocument/diagnostic':
        assert pull
        result = dict(kind='full',items=errors(uri))
    elif method == 'textDocument/prepareCallHierarchy':
        if '--slow-hierarchy' in sys.argv: time.sleep(.15)
        result = [item('z_callee.ts','greet'),item('../outside.ts','escape')]
    elif method == 'callHierarchy/incomingCalls':
        assert params['item']['name'] == 'greet'
        result = [{'from':item(path,'invoke'),'fromRanges':[position(1)]}
                  for path in ('a_caller.ts','../outside.ts')]
    elif method == 'shutdown': pass
    elif method == 'exit': break
    if 'id' in msg: send(id=msg['id'],result=result)
"#;

struct Workspace {
    dir: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("toshi-lsp-test-{}-{id}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let ws = Self {
            dir: dir.canonicalize().unwrap().join("test space"),
        };
        fs::create_dir(&ws.dir).unwrap();
        ws.write("../server.py", MOCK);
        ws.write("../outside.ts", "");
        ws.write(CALLER, "function invoke() {\n  greet(x);\n}\n");
        ws.write(CALLEE, "function greet(x) {}\n");
        ws
    }
    fn root(&self) -> &str {
        self.dir.to_str().unwrap()
    }
    fn write(&self, path: &str, text: &str) {
        fs::write(self.dir.join(path), text).unwrap();
    }
    fn pool(&self, mode: &str) -> Arc<WarmLspPool> {
        Arc::new(WarmLspPool::with_config(self.pool_config(mode)))
    }
    fn pool_config(&self, mode: &str) -> LspPoolConfig {
        let raw = json!({"ts":{"id":"mock","command":"python3",
            "args":["-u", self.dir.join("../server.py"), mode], "debounce_ms":20}});
        LspPoolConfig {
            trusted_roots: vec![self.dir.clone()],
            overrides: parse_server_overrides(&raw.to_string()),
            allow_path_discovery: false,
            ..Default::default()
        }
    }
    fn warm(&self, pool: &WarmLspPool) {
        assert!(matches!(
            pool.warm_diagnostics(
                self.root(),
                CALLEE,
                &crate::QueryOptions::default()
                    .with_timeout(WAIT)
                    .with_trigger_warm(true)
            ),
            State::Warming { .. }
        ));
        assert!(pool.wait_for_start());
    }
    fn diagnostics(&self, pool: &WarmLspPool, config: &LspConfig) -> Vec<DiagnosticItem> {
        match pool.warm_diagnostics(
            self.root(),
            CALLER,
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(false)
                .with_config(config),
        ) {
            State::Ready { diagnostics, .. } => diagnostics,
            other => panic!("expected diagnostics, got {other:?}"),
        }
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.dir.parent().unwrap());
    }
}

#[test]
fn default_on_env_and_explicit_overrides() {
    assert!(parse_lsp_enabled_env(None));
    assert!(
        [" 1 ", "YES", "True", "on", " ON "]
            .into_iter()
            .all(is_truthy_env)
    );
    assert!(
        ["0", "false", "FALSE", "no", "off", " off "]
            .into_iter()
            .all(is_falsy_env)
    );
    for raw in ["1", "true", "yes", "on", " ON ", ""] {
        assert!(
            parse_lsp_enabled_env(Some(raw)),
            "expected enabled for {raw:?}"
        );
    }
    for raw in ["0", "false", "FALSE", "no", "NO", "off", " off "] {
        assert!(
            !parse_lsp_enabled_env(Some(raw)),
            "expected disabled for {raw:?}"
        );
    }
    let raw = r#"[{"extensions":[".tsx"],"command":"example","id":"test","args":["x"]}]"#;
    let catalog = ServerCatalog {
        overrides: parse_server_overrides(raw),
        allow_path_discovery: false,
    };
    let spec = catalog.resolve(Path::new("x.tsx")).unwrap();
    assert_eq!(spec.language_id, "typescriptreact");
    assert_eq!(spec.args, ["x"]);
    assert!(catalog.resolve(Path::new("x.rs")).is_none());
}

#[test]
fn warm_diagnostics_follow_edits_and_respect_opt_out() {
    let ws = Workspace::new();
    ws.write(CALLER, "  OK\n");
    let pool = ws.pool("");
    ws.warm(&pool);
    let config = LspConfig::default();
    assert!(ws.diagnostics(&pool, &config).is_empty());
    ws.write(CALLER, "  TYPE_ERROR\n");
    let errors = ws.diagnostics(&pool, &config);
    assert_eq!(errors.len(), 1);
    let err = &errors[0];
    assert_eq!((err.path.as_str(), err.line, err.column), (CALLER, 1, 3));
    assert_eq!(err.code.as_deref(), Some("TS2322"));
    assert_eq!(err.message, "type mismatch");
    ws.write(CALLER, "  OK\n");
    assert!(ws.diagnostics(&pool, &config).is_empty());
    ws.write("notes.txt", "TYPE_ERROR");
    assert!(matches!(
        pool.warm_diagnostics(
            ws.root(),
            "notes.txt",
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(false)
        ),
        State::Unavailable { .. }
    ));
    let disabled = LspConfig {
        enabled: Some(false),
        ..config
    };
    ws.write(CALLER, "  TYPE_ERROR\n");
    assert_eq!(
        pool.warm_diagnostics(
            ws.root(),
            CALLER,
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(true)
                .with_config(&disabled)
        ),
        State::Unavailable {
            reason: DISABLED_REASON.into()
        }
    );
}

#[test]
fn disabled_session_never_warms_cold_pool() {
    let ws = Workspace::new();
    let pool = ws.pool("");
    let config = LspConfig {
        enabled: Some(false),
        ..Default::default()
    };
    for trigger in [false, true] {
        assert_eq!(
            pool.warm_diagnostics(
                ws.root(),
                CALLER,
                &crate::QueryOptions::default()
                    .with_timeout(WAIT)
                    .with_trigger_warm(trigger)
                    .with_config(&config)
            ),
            State::Unavailable {
                reason: DISABLED_REASON.into()
            }
        );
        assert!(!pool.reaper_started());
        assert!(!ws.dir.join("starts").exists());
    }
}

#[test]
fn config_servers_precede_env_and_keep_document_languages() {
    let catalog = ServerCatalog {
        overrides: parse_server_overrides(
            r#"{"tsx":{"command":"env-ts"},"go":{"command":"env-go"}}"#,
        ),
        allow_path_discovery: false,
    };
    let mut servers = serde_json::from_value(json!({
        "ts":{"command":"ts-server"}, "rs":{"command":"rust-server"},
        "python":{"command":"py-server"}, "lua":{"command":"lua-server"},
        "bad":{"command":" "}, "nul":{"command":"bad\0"}, "arg":{"command":"bad","args":["\0"]}
    }))
    .unwrap();
    let resolve =
        |path: &str, servers: &_| catalog.resolve_with_overrides(Path::new(path), servers);
    for (path, command, language) in [
        ("a.tsx", "ts-server", "typescriptreact"),
        ("a.jsx", "ts-server", "javascriptreact"),
        ("a.cjs", "ts-server", "javascript"),
        ("a.rs", "rust-server", "rust"),
        ("a.pyi", "py-server", "python"),
        ("a.go", "env-go", "go"),
        ("a.lua", "lua-server", "lua"),
    ] {
        let spec = resolve(path, &servers).unwrap();
        assert_eq!(spec.command, command);
        assert_eq!(spec.language_id, language);
    }
    for path in ["a.bad", "a.nul", "a.arg"] {
        assert!(resolve(path, &servers).is_none());
    }
    servers.insert(
        "javascript".into(),
        serde_json::from_value(json!({"command":"js-server"})).unwrap(),
    );
    assert_eq!(resolve("a.jsx", &servers).unwrap().command, "js-server");
    assert_eq!(resolve("a.mts", &servers).unwrap().command, "ts-server");
}

#[test]
fn unset_and_explicit_disable_leave_the_pool_dormant() {
    for default_enabled in [false, true] {
        let ws = Workspace::new();
        let config = LspConfig {
            enabled: default_enabled.then_some(false),
            ..Default::default()
        };
        let pool = Arc::new(WarmLspPool::with_config(LspPoolConfig {
            default_enabled,
            ..ws.pool_config("")
        }));
        ws.write(CALLER, "OK");
        assert_eq!(
            pool.warm_diagnostics(
                ws.root(),
                CALLER,
                &crate::QueryOptions::default()
                    .with_timeout(WAIT)
                    .with_trigger_warm(true)
                    .with_config(&config)
            ),
            State::Unavailable {
                reason: DISABLED_REASON.into()
            }
        );
        assert!(!pool.reaper_started());
        assert!(!ws.dir.join("starts").exists());
    }
}

#[test]
fn invalid_config_never_falls_back_to_an_enabled_pool() {
    for raw in [
        "{",
        r#""{""#,
        r#"{"enabled":null}"#,
        r#"{"enabled":true,"unknown":true}"#,
        r#"{"servers":{"typescript":{"command":""}}}"#,
    ] {
        let config = serde_json::from_str::<LspConfig>(raw);
        assert!(
            config.is_err() || config.unwrap().validate().is_err(),
            "{raw}"
        );
    }
}

#[test]
fn user_config_warms_verifies_and_enriches_without_env_opt_in() {
    let ws = Workspace::new();
    let value = json!({"enabled":true, "servers":{"typescript":{
        "command":"python3", "args":["-u", ws.dir.join("../server.py")]
    }}});
    let config: LspConfig = serde_json::from_value(value).unwrap();
    let pool = Arc::new(WarmLspPool::with_config(LspPoolConfig {
        default_enabled: false,
        ..ws.pool_config("--crash")
    }));
    assert!(!pool.reaper_started());
    ws.write(CALLER, "function invoke() {\n  greet(x);\n}\n// OK\n");
    assert_eq!(
        pool.warm_diagnostics(
            ws.root(),
            CALLER,
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(true)
                .with_config(&config)
        ),
        State::Warming {
            server: "config:typescript".into()
        }
    );
    assert!(pool.wait_for_start() && pool.reaper_started());
    assert!(ws.diagnostics(&pool, &config).is_empty());
    ws.write(
        CALLER,
        "function invoke() {\n  greet(x);\n}\n// TYPE_ERROR\n",
    );
    assert_eq!(ws.diagnostics(&pool, &config).len(), 1);
    assert_live_hierarchy(&ws, pool.clone(), &config);
    for changed in ["command", "args"] {
        let mut other = config.clone();
        let server = other.servers.get_mut("typescript").unwrap();
        if changed == "command" {
            server.command = "sh".into();
        } else {
            server.args.push("--pull".into());
        }
        assert!(
            matches!(pool.warm_diagnostics(ws.root(), CALLEE, &crate::QueryOptions::default().with_timeout(WAIT).with_trigger_warm(false).with_config(&other)),
            State::Unavailable { reason } if reason == "server cold")
        );
    }
    assert_eq!(
        fs::read_to_string(ws.dir.join("starts")).unwrap(),
        "started\n"
    );
}

#[test]
fn patch_publishes_both_files_before_first_pull() {
    let ws = Workspace::new();
    let pool = ws.pool("--pull");
    ws.warm(&pool);
    let files = [
        (CALLER, "function invoke() {\n  greet(x, y);\n}\n"),
        (CALLEE, "function greet(x, y) {}\n"),
    ];
    for (path, text) in files {
        ws.write(path, text);
    }
    assert_eq!(
        pool.sync_warm_documents(
            ws.root(),
            &files,
            &crate::QueryOptions::default().with_timeout(WAIT)
        ),
        2
    );
    assert!(ws.diagnostics(&pool, &LspConfig::default()).is_empty());
}

#[test]
fn push_delta_distinguishes_existing_error() {
    let ws = Workspace::new();
    ws.write(CALLER, "  TYPE_ERROR\n  OK\n");
    let pool = ws.pool("");
    ws.warm(&pool);
    let config = LspConfig::default();
    let before = ws.diagnostics(&pool, &config);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].line, 1);
    ws.write(CALLER, "  TYPE_ERROR\n  TYPE_ERROR\n");
    let mut after = ws.diagnostics(&pool, &config);
    after.retain(|d| !before.contains(d));
    assert_eq!(after.len(), 1);
    let err = &after[0];
    assert_eq!((err.path.as_str(), err.line, err.column), (CALLER, 2, 3));
    assert_eq!(err.code.as_deref(), Some("TS2322"));
    assert_eq!(err.message, "type mismatch");
}

#[test]
fn warming_and_missing_are_not_clean() {
    let ws = Workspace::new();
    let pool = ws.pool("--slow-init");
    ws.write(CALLER, "OK");
    assert!(matches!(
        pool.incoming_call_edges(
            ws.root(),
            CALLER,
            0,
            0,
            &crate::QueryOptions::default().with_trigger_warm(false)
        ),
        crate::LspQueryState::Unavailable(_)
    ));
    assert_eq!(
        pool.sync_warm_documents(
            ws.root(),
            &[(CALLER, "OK")],
            &crate::QueryOptions::default().with_timeout(WAIT)
        ),
        0
    );
    assert!(!pool.wait_for_start());
    assert!(!pool.reaper_started());
    assert_eq!(
        pool.warm_diagnostics(
            ws.root(),
            CALLER,
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(true)
        ),
        State::Warming {
            server: "mock".into()
        }
    );
    assert!(matches!(
        pool.warm_diagnostics(
            ws.root(),
            CALLER,
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(true)
        ),
        State::Warming { .. }
    ));
    ws.write("a.txt", "OK");
    assert_eq!(
        pool.warm_diagnostics(
            ws.root(),
            "a.txt",
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(true)
        ),
        State::Unavailable {
            reason: "no language server".into()
        }
    );
    pool.shutdown();
    assert!(!pool.wait_for_start());
}

#[test]
fn hierarchy_honors_remaining_budget() {
    let ws = Workspace::new();
    let pool = ws.pool("--slow-hierarchy");
    ws.warm(&pool);
    for timeout in [Duration::ZERO, Duration::from_millis(10)] {
        let start = std::time::Instant::now();
        let edges = pool.incoming_call_edges(
            ws.root(),
            CALLEE,
            0,
            9,
            &crate::QueryOptions::default()
                .with_timeout(timeout)
                .with_trigger_warm(false),
        );
        assert!(matches!(edges, crate::LspQueryState::Unavailable(_)));
        assert!(start.elapsed() < Duration::from_millis(120));
    }
}

#[test]
fn hierarchy_reports_live_callers_and_rejects_outside_edges() {
    let ws = Workspace::new();
    let pool = ws.pool("");
    ws.warm(&pool);
    assert_live_hierarchy(&ws, pool, &LspConfig::default());
}

fn assert_live_hierarchy(ws: &Workspace, pool: Arc<WarmLspPool>, config: &LspConfig) {
    let mut edges = pool
        .incoming_call_edges(
            ws.root(),
            CALLEE,
            0,
            9,
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(false)
                .with_config(config),
        )
        .into_option()
        .unwrap();
    assert_eq!(edges.len(), 1);
    let edge = edges.pop().unwrap();
    assert_eq!((edge.caller_line, edge.callee_line), (2, 1));
    assert_eq!(edge.caller_path, CALLER);
    assert_eq!(edge.callee_path, CALLEE);
    assert_eq!(edge.caller_symbol.as_deref(), Some("invoke"));
    assert_eq!(edge.callee_symbol, "greet");
}

#[test]
fn shutdown_and_drop_reap_process() {
    let ws = Workspace::new();
    for explicit in [true, false] {
        let pool = ws.pool("");
        ws.warm(&pool);
        let pid = pool.child_pid().unwrap();
        #[cfg(not(target_os = "linux"))]
        assert_ne!(pid, 0);
        #[cfg(target_os = "linux")]
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        #[cfg(target_os = "linux")]
        assert!(proc_dir.exists());
        if explicit {
            pool.shutdown();
        }
        drop(pool);
        #[cfg(target_os = "linux")]
        assert!(!proc_dir.exists());
    }
}

#[test]
fn rejects_escapes_and_backs_off_crashes() {
    let ws = Workspace::new();
    assert!(resolve_confined_path(ws.root(), "../outside.ts").is_none());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../outside.ts", ws.dir.join("escape.ts")).unwrap();
        assert!(resolve_confined_path(ws.root(), "escape.ts").is_none());
    }
    let pool = ws.pool("--crash");
    assert!(matches!(
        pool.warm_diagnostics(
            ws.root(),
            CALLER,
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(true)
        ),
        State::Warming { .. }
    ));
    assert!(!pool.wait_for_start());
    assert!(
        matches!(pool.warm_diagnostics(ws.root(), CALLER, &crate::QueryOptions::default().with_timeout(WAIT).with_trigger_warm(true)),State::Unavailable{reason} if reason.contains("cooldown"))
    );
    assert_eq!(
        fs::read_to_string(ws.dir.join("starts")).unwrap(),
        "started\n"
    );
}

#[test]
fn strict_framing_and_uri_roundtrip() {
    let mut buf = vec![];
    let msg = json!({"v":"é"});
    write_frame(&mut buf, &msg).unwrap();
    let mut input = buf.as_slice();
    assert_eq!(read_frame(&mut input).unwrap(), Some(msg));
    assert_eq!(read_frame(&mut input).unwrap(), None);
    for invalid in [
        "Content-Length: +2",
        "Content-Length: 2\r\nContent-Length: 3",
        "Content-Length: 16777217",
        "Content-Length: 99999999999999999999999999",
        "X: 2",
    ] {
        let data = format!("{invalid}\r\n\r\n{{}}");
        assert!(read_frame(&mut data.as_bytes()).is_err());
    }
    assert_eq!(
        read_frame(&mut &b"Content-Length: 3\r\n\r\n{}"[..])
            .unwrap_err()
            .kind(),
        ErrorKind::UnexpectedEof
    );
    let path = Path::new("/x %/é#y.ts");
    assert_eq!(
        file_uri_to_path(&path_to_file_uri(path)).as_deref(),
        Some(path)
    );
    for malformed in [
        "https://a",
        "file://host/a",
        "file:///bad%xx",
        "file:///%00",
    ] {
        assert!(file_uri_to_path(malformed).is_none());
    }
}
