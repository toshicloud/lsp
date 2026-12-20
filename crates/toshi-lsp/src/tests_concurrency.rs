//! End-to-end protocol and pool concurrency regressions with a stdio server.
use crate::client::{LspClient, PositionEncoding};
use crate::protocol::path_to_file_uri;
use crate::tests_reliability::Fixture;
use crate::{
    LspBridge, LspConfig, LspDiagnosticsState as State, LspPoolConfig, ServerSpec, WarmLspPool,
};
use serde_json::{Value, json};
use std::fs;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(3);

const SERVER: &str = r#"
import json,sys,select
mode=sys.argv[1]
def send(**msg):
    raw=json.dumps(dict(jsonrpc="2.0",**msg)).encode()
    sys.stdout.buffer.write(('Content-Length: %d\r\n\r\n'%len(raw)).encode()+raw)
    sys.stdout.buffer.flush()
def issue(msg):
    return dict(range=dict(start=dict(line=0,character=4)),message=msg)
def publish(uri,msg):
    send(method="textDocument/publishDiagnostics",params=dict(uri=uri,diagnostics=[issue(msg),issue("shared")]))
def status(ready):
    send(method="experimental/serverStatus",params=dict(health="ok",quiescent=ready))
def report(mid, label):
    send(id=mid,result=dict(kind="full",resultId=str(mid),items=[issue(label),issue("shared")]))
n=0
first=None
while True:
    line=sys.stdin.buffer.readline()
    if not line: break
    size=int(line.split(b':')[1])
    sys.stdin.buffer.readline()
    msg=json.loads(sys.stdin.buffer.read(size))
    with open('log','a') as f: f.write(json.dumps(msg)+'\n')
    method=msg.get("method")
    mid=msg.get("id")
    params=msg.get("params") or {}
    uri=params.get("textDocument",{}).get("uri")
    if method=="initialize":
        if mode.startswith("stall:"):
            import socket
            sock=socket.create_connection(("127.0.0.1",int(mode.split(":")[1])))
            continue
        if mode=="status": status(False)
        if mode=="dual":
            send(id="cfg",method="workspace/configuration",params=dict(items=[dict(section=s) for s in ["gopls","gopls.a.b","gopls.missing"]]))
        caps=dict(hoverProvider=True,definitionProvider=True,positionEncoding="utf-8",
                  typeDefinitionProvider=True,implementationProvider=True,workspaceSymbolProvider=True)
        if mode!="batch": caps["diagnosticProvider"]=dict(identifier="primary")
        send(id=mid,result=dict(capabilities=caps))
    elif method=="textDocument/didOpen":
        if mode=="batch": publish(uri,"stale")
        if mode=="dual": publish(uri,"flycheck")
        if mode=="status":
            if select.select([sys.stdin.buffer],[],[],0.1)[0]: sys.exit(1)
            status(True)
    elif method=="workspace/didChangeWatchedFiles" and mode=="batch":
        publish(params["changes"][0]["uri"],"updated")
    elif method=="textDocument/diagnostic":
        n+=1
        if mode=="retry" and n<=4:
            send(id=mid,error=dict(code=-32801 if n%2 else -32802))
        elif mode=="refresh" and n==2:
            assert "previousResultId" in params
            first=mid
            send(id="refresh",method="workspace/diagnostic/refresh",params={})
        elif mode=="concurrent":
            if first is None: first=mid
            else:
                report(mid,"fast")
                report(first,"slow")
        else: report(mid,"pull")
    elif mid=="refresh":
        assert msg==dict(jsonrpc="2.0",id="refresh",result=None)
        report(first,"interrupted")
    elif method in ("textDocument/typeDefinition","textDocument/implementation"):
        pos=params["position"]
        assert pos==dict(line=0,character=4)
        location=dict(uri=uri,range=dict(start=pos,end=pos))
        if first is None: first=(mid,location)
        else:
            send(id=mid,result=location)
            send(id=first[0],result=first[1])
    elif method=="workspace/symbol":
        from pathlib import Path
        pos=dict(line=0,character=4)
        location=dict(uri=Path("a.ts").resolve().as_uri(),range=dict(start=pos,end=pos))
        send(id=mid,result=[dict(name="hello",kind=12,location=location)])
    elif method=="textDocument/definition":
        pos=params["position"]
        send(id=mid,result=dict(uri=uri,range=dict(start=pos,end=pos)))
    elif method=="textDocument/hover": send(id=mid,result=dict(contents="ok"))
    elif method=="shutdown": send(id=mid,result=None)
    elif method=="exit": break
"#;

fn spec(dir: &Fixture, mode: &str) -> ServerSpec {
    for name in ["a.ts", "b.ts"] {
        fs::write(dir.0.join(name), "😀hello").unwrap();
    }
    ServerSpec {
        id: "gopls".into(),
        language_id: "typescript".into(),
        command: "python3".into(),
        args: vec!["-u".into(), "-c".into(), SERVER.into(), mode.into()],
        extensions: vec!["ts".into()],
        debounce_ms: 0,
        initialization_options: Some(json!({"a":{"b":1}})),
    }
}

fn root(dir: &Fixture) -> &str {
    dir.0.to_str().unwrap()
}

fn pool(dir: &Fixture, mode: &str) -> WarmLspPool {
    WarmLspPool::with_config(LspPoolConfig {
        overrides: vec![spec(dir, mode)],
        allow_path_discovery: false,
        trusted_roots: vec![dir.0.clone()],
        max_clients: 1,
        ..Default::default()
    })
}

fn log(dir: &Fixture) -> Vec<Value> {
    fs::read_to_string(dir.0.join("log"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn ready(pool: &WarmLspPool, dir: &Fixture, file: &str) -> Vec<String> {
    let state = pool.warm_diagnostics(
        root(dir),
        file,
        &crate::QueryOptions::default()
            .with_timeout(WAIT)
            .with_trigger_warm(false),
    );
    let State::Ready { diagnostics, .. } = state else {
        panic!("{state:?}")
    };
    diagnostics.into_iter().map(|item| item.message).collect()
}

#[test]
fn dual_diagnostics_preserve_flycheck_and_negotiate_columns() {
    let dir = Fixture::new();
    let client = LspClient::spawn_for_root(&dir.0, &spec(&dir, "dual"), WAIT, true).unwrap();
    let uri = path_to_file_uri(&dir.0.join("a.ts"));
    let (version, seq) = client
        .documents(WAIT)
        .unwrap()
        .sync(&uri, "typescript", "😀hello")
        .unwrap();
    let items = client.query_diagnostics(&uri, version, seq, WAIT).unwrap();
    assert_eq!(
        items
            .iter()
            .map(|item| item.message.as_str())
            .collect::<Vec<_>>(),
        ["pull", "shared", "flycheck"]
    );
    assert!(items.iter().all(|item| item.column == 3));
    assert_eq!(client.position_encoding(), PositionEncoding::Utf8);
    assert_eq!(
        PositionEncoding::Utf32.convert("😀hello", 1, PositionEncoding::Utf16),
        Some(2)
    );
    assert_eq!(
        client.goto_definition(&dir.0, &uri, 0, 2, WAIT).unwrap()[0].character,
        2
    );
    let messages = log(&dir);
    let params = &messages[0]["params"];
    assert_eq!(
        params["capabilities"]["workspace"]["workspaceFolders"],
        true
    );
    assert_eq!(params["workspaceFolders"][0]["uri"], params["rootUri"]);
    assert_eq!(
        params["capabilities"]["general"]["positionEncodings"],
        json!(["utf-16", "utf-8", "utf-32"])
    );
    assert_eq!(
        params["capabilities"]["experimental"]["serverStatusNotification"],
        true
    );
    assert_eq!(
        messages.iter().find(|m| m["id"] == "cfg").unwrap()["result"],
        json!([{"a":{"b":1},"directoryFilters":["-**/node_modules","-**/.git","-**/target"]},1,null])
    );
    assert_eq!(
        messages
            .iter()
            .find(|m| m["method"] == "textDocument/diagnostic")
            .unwrap()["params"]["identifier"],
        "primary"
    );
    assert_eq!(
        messages.last().unwrap()["params"]["position"]["character"],
        4
    );
}

#[test]
fn refresh_is_acknowledged_during_pull_and_discards_old_result_ids() {
    let dir = Fixture::new();
    let pool = pool(&dir, "refresh");
    pool.ensure_ready(root(&dir), "a.ts", &LspConfig::default())
        .unwrap();
    for label in ["pull", "interrupted", "pull"] {
        assert_eq!(ready(&pool, &dir, "a.ts")[0], label);
    }
    let log = log(&dir);
    assert!(
        log.last().unwrap()["params"]
            .get("previousResultId")
            .is_none()
    );
}

#[test]
fn retries_four_transient_pull_errors() {
    let dir = Fixture::new();
    let pool = pool(&dir, "retry");
    pool.ensure_ready(root(&dir), "a.ts", &LspConfig::default())
        .unwrap();
    assert_eq!(ready(&pool, &dir, "a.ts")[0], "pull");
    assert_eq!(
        log(&dir)
            .iter()
            .filter(|m| m["method"] == "textDocument/diagnostic")
            .count(),
        5
    );
}

#[test]
fn quiescent_status_releases_diagnostics() {
    let dir = Fixture::new();
    let pool = pool(&dir, "status");
    pool.ensure_ready(root(&dir), "a.ts", &LspConfig::default())
        .unwrap();
    assert_eq!(ready(&pool, &dir, "a.ts")[0], "pull");
}

#[test]
fn two_files_can_have_outstanding_requests_on_one_server() {
    let dir = Fixture::new();
    let pool = pool(&dir, "concurrent");
    pool.ensure_ready(root(&dir), "a.ts", &LspConfig::default())
        .unwrap();
    // The server holds the first response until it receives the other request.
    std::thread::scope(|s| {
        let first = s.spawn(|| ready(&pool, &dir, "a.ts"));
        let second = ready(&pool, &dir, "b.ts");
        let mut labels = [first.join().unwrap()[0].clone(), second[0].clone()];
        labels.sort();
        assert_eq!(labels, ["fast", "slow"]);
    });
}

#[test]
fn semantic_queries_share_a_server_and_return_utf16_columns() {
    let dir = Fixture::new();
    let pool = pool(&dir, "semantic");
    let config = LspConfig::default();
    let root = root(&dir);
    pool.ensure_ready(root, "a.ts", &config).unwrap();
    // Neither response is released until both pinned requests arrive.
    std::thread::scope(|s| {
        let first = s.spawn(|| {
            pool.goto_type_definition(
                root,
                "a.ts",
                0,
                2,
                &crate::QueryOptions::default().with_config(&config),
            )
            .into_option()
            .unwrap()
        });
        let second = pool
            .goto_implementation(
                root,
                "b.ts",
                0,
                2,
                &crate::QueryOptions::default().with_config(&config),
            )
            .into_option()
            .unwrap();
        for locations in [first.join().unwrap(), second] {
            assert_eq!(locations[0].character, 2);
            assert_eq!(locations[0].snippet.as_deref(), Some("😀hello"));
        }
    });
    let symbols = pool
        .workspace_symbols(
            root,
            "a.ts",
            "hello",
            &crate::QueryOptions::default()
                .with_max_results(1)
                .with_config(&config),
        )
        .into_option()
        .unwrap();
    assert_eq!(symbols[0].character, 2);
}

#[test]
fn batch_fences_old_push_for_unchanged_peer() {
    let dir = Fixture::new();
    let pool = pool(&dir, "batch");
    pool.ensure_ready(root(&dir), "a.ts", &LspConfig::default())
        .unwrap();
    for path in ["a.ts", "b.ts"] {
        assert_eq!(ready(&pool, &dir, path)[0], "stale");
    }
    assert_eq!(
        pool.sync_warm_documents(
            root(&dir),
            &[("b.ts", "😀hello"), ("a.ts", "😀edit")],
            &crate::QueryOptions::default().with_timeout(WAIT)
        ),
        2
    );
    // Keep the new publication behind a separate notification so the old
    // snapshot cannot pass simply because the server processed the batch quickly.
    assert!(matches!(
        pool.warm_diagnostics(root(&dir), "b.ts", &crate::QueryOptions::default().with_timeout(Duration::from_millis(100)).with_trigger_warm(false)),
        State::Unavailable { reason } if reason == "diagnostics unavailable or timed out"
    ));
    assert_eq!(
        pool.notify_files_changed(root(&dir), &["b.ts"], &crate::QueryOptions::default()),
        1
    );
    assert_eq!(ready(&pool, &dir, "b.ts")[0], "updated");
}

#[test]
fn save_only_disk_content_and_close_before_reopening() {
    let dir = Fixture::new();
    let pool = pool(&dir, "lifecycle");
    let root = root(&dir);
    let config = LspConfig::default();
    pool.ensure_ready(root, "a.ts", &config).unwrap();
    ready(&pool, &dir, "a.ts");
    assert_eq!(
        pool.sync_warm_documents(
            root,
            &[("a.ts", "😀edit")],
            &crate::QueryOptions::default().with_timeout(WAIT)
        ),
        1
    );
    assert_eq!(
        pool.notify_files_changed(root, &["a.ts"], &crate::QueryOptions::default()),
        1
    );
    fs::write(dir.0.join("a.ts"), "😀edit").unwrap();
    ready(&pool, &dir, "a.ts");
    assert_eq!(
        pool.close_documents(root, &["a.ts"], &crate::QueryOptions::default()),
        1
    );
    ready(&pool, &dir, "a.ts");
    let log = log(&dir);
    let methods: Vec<_> = log.iter().filter_map(|m| m["method"].as_str()).collect();
    assert_eq!(
        &methods[4..],
        [
            "textDocument/didChange",
            "workspace/didChangeWatchedFiles",
            "textDocument/didSave",
            "textDocument/diagnostic",
            "textDocument/didClose",
            "textDocument/didOpen",
            "textDocument/diagnostic"
        ]
    );
    assert!(
        log.last().unwrap()["params"]
            .get("previousResultId")
            .is_none()
    );
    pool.restart(root, "typescript", &crate::QueryOptions::default());
    assert!(!pool.wait_for_start());
    pool.ensure_ready(root, "a.ts", &config).unwrap();
    assert!(pool.wait_for_start());
}

#[test]
fn saturated_warmups_are_rejected_and_shutdown_interrupts_initialize() {
    use std::net::TcpListener;
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let dir = Fixture::new();
    let pool = pool(
        &dir,
        &format!("stall:{}", listener.local_addr().unwrap().port()),
    );
    let nested = dir.0.join("other");
    fs::create_dir(&nested).unwrap();
    fs::write(nested.join("a.ts"), "").unwrap();
    fs::write(nested.join("package.json"), "{}").unwrap();
    assert!(matches!(
        pool.warm_diagnostics(
            root(&dir),
            "a.ts",
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(true)
        ),
        State::Warming { .. }
    ));
    let (tx, rx) = std::sync::mpsc::channel();
    let addr = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let _ = tx.send(listener.accept());
    });
    let connected = rx.recv_timeout(WAIT);
    if connected.is_err() {
        let _ = std::net::TcpStream::connect(addr);
    }
    worker.join().unwrap();
    let _socket = connected.unwrap().unwrap();
    assert!(matches!(
        pool.warm_diagnostics(nested.to_str().unwrap(), "a.ts", &crate::QueryOptions::default().with_timeout(WAIT).with_trigger_warm(true)),
        State::Unavailable { reason } if reason == "warmup capacity reached"
    ));
    let start = Instant::now();
    pool.shutdown();
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(!pool.reaper_started());
}

#[test]
fn wait_ready_applies_hook_and_status_tracks_one_generation() {
    use crate::{CommandSpec, LspError, QueryOptions, SpawnContext};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let dir = Fixture::new();
    let seen = Arc::new(AtomicUsize::new(0));
    let calls = seen.clone();
    let hook = move |ctx: &SpawnContext<'_>, cmd: &mut CommandSpec| -> Result<(), LspError> {
        assert!(ctx.trusted);
        assert_eq!(ctx.root, cmd.current_dir);
        assert_eq!(ctx.server_id, "gopls");
        assert!(cmd.env.iter().any(|(k, v)| k == "GOENV" && v == "off"));
        calls.fetch_add(1, Ordering::Relaxed);
        cmd.args.insert(
            0,
            std::mem::replace(&mut cmd.program, "/usr/bin/env".into()),
        );
        Ok(())
    };
    let config = LspPoolConfig::default()
        .with_overrides(vec![spec(&dir, "")])
        .with_trusted_roots(vec![dir.0.clone()])
        .with_spawn_hook(Arc::new(hook));
    let pool = WarmLspPool::with_config(config);
    let opts = QueryOptions::default()
        .with_wait_ready(true)
        .with_timeout(WAIT);
    let bridge: &dyn LspBridge = &pool;
    assert_eq!(
        bridge.resolve_symbol(root(&dir), "a.ts", "hello", &opts),
        Some((0, 2))
    );
    for _ in 0..2 {
        assert!(matches!(
            bridge.warm_diagnostics(root(&dir), "a.ts", &opts),
            State::Ready { .. }
        ));
    }
    let status = pool.status();
    assert_eq!(status.warming, 0);
    assert_eq!(status.clients.len(), 1);
    let client = &status.clients[0];
    assert_eq!(client.server_id, "gopls");
    assert_eq!(client.languages, ["typescript"]);
    assert!(client.pid.is_some());
    #[cfg(target_os = "linux")]
    assert!(client.rss_bytes.is_some_and(|rss| rss > 0));
    assert_eq!(seen.load(Ordering::Relaxed), 1);
    pool.shutdown();
    assert!(pool.status().clients.is_empty());
}

#[test]
fn hook_can_veto_before_launch_and_untrusted_commands_never_reach_it() {
    use crate::{CommandSpec, LspError, SpawnContext};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let dir = Fixture::new();
    let seen = Arc::new(AtomicBool::new(false));
    let called = seen.clone();
    let hook = move |_: &SpawnContext<'_>, _: &mut CommandSpec| {
        called.store(true, Ordering::Release);
        Err(LspError::InvalidConfig {
            message: "veto".into(),
        })
    };
    let config = LspPoolConfig::default()
        .with_overrides(vec![spec(&dir, "")])
        .with_spawn_hook(Arc::new(hook));
    let blocked = WarmLspPool::with_config(config.clone());
    assert!(matches!(
        blocked.ensure_ready(root(&dir), "a.ts", &LspConfig::default()),
        Err(LspError::UntrustedWorkspace { .. })
    ));
    assert!(!seen.load(Ordering::Acquire));
    let trusted = WarmLspPool::with_config(config.with_trusted_roots(vec![dir.0.clone()]));
    assert!(
        trusted
            .ensure_ready(root(&dir), "a.ts", &LspConfig::default())
            .is_err()
    );
    assert!(seen.load(Ordering::Acquire));
    assert!(!dir.0.join("log").exists());
}
