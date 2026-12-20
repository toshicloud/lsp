//! LSP workspace trust and protocol regression tests.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::{LspBridge, LspDiagnosticsState as State};
use serde_json::{Value, json};

use crate::client::LspClient;
use crate::detect::{ServerSpec, find_on_path};
use crate::hardening::{checked_options, scrubbed_env_for_spec};
use crate::pool::{LspPoolConfig, WarmLspPool};
use crate::protocol::{MAX_FRAME_BYTES, PushDiagnostics, path_to_file_uri};
use crate::trust::{is_trusted_root, read_bounded, workspace_root};

const WAIT: Duration = Duration::from_secs(3);

pub(super) struct Fixture(pub(super) PathBuf);

impl Fixture {
    pub(super) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "toshi-lsp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }

    fn dir(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn server(&self, id: &str, mode: &str) -> ServerSpec {
        if id != "mock" {
            return crate::tests_security::named_server(&self.0, id, MOCK, mode);
        }
        let server = self.0.join("server.py");
        fs::write(&server, MOCK).unwrap();
        ServerSpec {
            id: id.into(),
            language_id: String::new(),
            command: "python3".into(),
            args: vec!["-u".into(), server.to_str().unwrap().into(), mode.into()],
            extensions: vec!["ts".into(), "py".into()],
            debounce_ms: 0,
            initialization_options: None,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pool(spec: ServerSpec, trusted_roots: Vec<PathBuf>) -> WarmLspPool {
    WarmLspPool::with_config(LspPoolConfig {
        overrides: vec![spec],
        allow_path_discovery: false,
        trusted_roots,
        max_clients: 2,
        ..Default::default()
    })
}

#[test]
fn untrusted_rust_options_cannot_restore_execution() {
    let dir = Fixture::new();
    let mut spec = dir.server("rust-analyzer", "");
    spec.command = spec.id.clone();
    spec.initialization_options = Some(
        json!({"cargo":{"buildScripts":{"enable":true},"features":["other"]},"procMacro":{"enable":true},"checkOnSave":true,"check":{"command":"clippy"}}),
    );
    let safe = checked_options(&dir.0, &dir.0, &spec, false)
        .unwrap()
        .unwrap();
    assert_eq!(safe["checkOnSave"], false);
    assert_eq!(safe["check"]["command"], "");
    assert_eq!(safe["cargo"]["buildScripts"]["enable"], false);
    assert_eq!(safe["procMacro"]["enable"], false);
    assert_eq!(safe["cargo"]["features"], json!(["other"]));
    assert_eq!(
        checked_options(&dir.0, &dir.0, &spec, true)
            .unwrap()
            .unwrap()["check"]["command"],
        "clippy"
    );
}

#[test]
fn tsserver_pinned_outside_repo_unless_trusted() {
    let dir = Fixture::new();
    let root = dir.dir("repo");
    let local = dir
        .dir("repo/node_modules/typescript/lib")
        .join("tsserver.js");
    fs::write(&local, "").unwrap();
    let mut spec = dir.server("typescript-language-server", "");
    spec.initialization_options = Some(json!({"plugins":["custom"],"tsserver":{"path":local}}));
    // Simulate a host with no trusted global install, independent of the test host's PATH.
    assert_eq!(
        crate::hardening::options_with_discovery(&root, &spec, false, || None).unwrap_err(),
        "untrusted workspace: no trusted global tsserver.js found"
    );
    fs::write(root.join("file.ts"), "").unwrap();
    let trusted = pool(spec.clone(), vec![dir.0.clone()]);
    assert!(matches!(
        trusted.warm_diagnostics(
            root.to_str().unwrap(),
            "file.ts",
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(true)
        ),
        State::Warming { .. }
    ));
    assert!(trusted.wait_for_start());
    let init: Value = serde_json::from_slice(&fs::read(root.join("init.json")).unwrap()).unwrap();
    assert_eq!(
        init["initializationOptions"]["tsserver"]["path"],
        json!(local)
    );

    let global = dir
        .dir("prefix/lib/node_modules/typescript/lib")
        .join("tsserver.js");
    fs::write(&global, "").unwrap();
    let cmd = dir.dir("prefix/bin").join("typescript-language-server");
    fs::write(&cmd, "").unwrap();
    spec.command = cmd.to_str().unwrap().into();
    let opts = checked_options(&root, &root, &spec, false)
        .unwrap()
        .unwrap();
    assert_eq!(opts["plugins"], json!([]));
    assert_eq!(opts["tsserver"]["path"], json!(global));
}

#[test]
fn pyright_gate_checks_both_configs_and_trust_before_warmup() {
    let dir = Fixture::new();
    let root = dir.dir("repo");
    fs::write(root.join("file.py"), "").unwrap();
    let query = |pool: &WarmLspPool| {
        pool.warm_diagnostics(
            root.to_str().unwrap(),
            "file.py",
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(true),
        )
    };
    for (server, file, text) in [
        (
            "pyright-langserver",
            "pyrightconfig.json",
            r#"{"pythonPath":".venv/bin/python"}"#,
        ),
        (
            "basedpyright-langserver",
            "pyproject.toml",
            "[tool.basedpyright] # cfg\nvenvPath = 'venvs' # local\n",
        ),
        (
            "pyright-langserver",
            "pyproject.toml",
            "[tool.pyright]\npythonPath = \"./python\"\n",
        ),
        ("pyright-langserver", "pyrightconfig.json", "{"),
    ] {
        let spec = dir.server(server, "");
        fs::write(root.join(file), text).unwrap();
        let untrusted = pool(spec.clone(), vec![]);
        assert_eq!(
            query(&untrusted),
            State::Unavailable {
                reason: "untrusted workspace: repo-local pyright pythonPath/venvPath".into()
            }
        );
        assert!(!untrusted.reaper_started());
        let trusted = pool(spec, vec![root.clone()]);
        assert!(matches!(query(&trusted), State::Warming { .. }));
        assert!(trusted.wait_for_start());
        fs::remove_file(root.join(file)).unwrap();
    }
    fs::write(
        root.join("pyproject.toml"),
        "[other]\npythonPath = 'repo'\n[tool.pyright]\npythonPath = '/usr/bin/python3'",
    )
    .unwrap();
    let clean = pool(dir.server("pyright-langserver", ""), vec![]);
    assert!(matches!(query(&clean), State::Warming { .. }));
    assert!(clean.wait_for_start());
    let reply: Value = serde_json::from_slice(&fs::read(root.join("cfg.json")).unwrap()).unwrap();
    assert_eq!(reply, json!([{"pythonPath":""},{},{}]));
    assert!(!is_trusted_root(&root, &[PathBuf::from(".")]));
}

#[cfg(unix)]
#[test]
fn path_lists_and_executables_reject_workspace_aliases() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = Fixture::new();
    let root = dir.dir("repo");
    let safe = dir.dir("bin");
    let alias = dir.0.join("alias");
    symlink(&root, &alias).unwrap();
    let exe = root.join("tool");
    fs::write(&exe, "").unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
    symlink(&exe, safe.join("tool")).unwrap();
    let paths = std::env::join_paths([
        Path::new("."),
        &root,
        &alias,
        &safe,
        Path::new(""),
        &safe.join("../bin"),
    ])
    .unwrap();
    assert!(find_on_path(Some(&root), "tool", &paths).is_none());
    assert!(find_on_path(None, "tool", OsString::from(":.").as_os_str()).is_none());
    assert_eq!(find_on_path(None, "tool", &paths), Some(exe.clone()));
    let mut vars = vec![];
    for name in ["PATH", "NODE_PATH", "GOPATH"] {
        vars.push((name.into(), paths.clone()));
    }
    for name in [
        "VIRTUAL_ENV",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "GOROOT",
        "GOCACHE",
        "GOMODCACHE",
    ] {
        vars.push((name.into(), alias.clone().into_os_string()));
    }
    let env: HashMap<_, _> = scrubbed_env_for_spec(&root, &dir.server("gopls", ""), false, vars)
        .into_iter()
        .collect();
    for name in ["PATH", "NODE_PATH", "GOPATH"] {
        assert_eq!(env[&OsString::from(name)], safe.as_os_str());
    }
    assert_eq!(env.len(), 10);
    for (key, value) in [
        ("GOTOOLCHAIN", "local"),
        ("GOPROXY", "off"),
        ("GOSUMDB", "off"),
        ("CGO_ENABLED", "0"),
        ("GOVCS", "all:off"),
        ("GOENV", "off"),
        ("GOMEMLIMIT", "2GiB"),
    ] {
        assert_eq!(env[&OsString::from(key)], value);
    }
    let config = root.join("pyrightconfig.json");
    symlink(&exe, &config).unwrap();
    assert!(!crate::trust::pyright_safe(&root));
    assert!(read_bounded(&config, MAX_FRAME_BYTES).is_err());
    fs::write(&exe, "1234").unwrap();
    assert!(read_bounded(&exe, 3).is_err());
}

#[cfg(unix)]
#[test]
fn nested_package_excludes_sibling_toolchain_and_path() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Fixture::new();
    let repo = dir.dir("repo");
    let member = dir.dir("repo/crates/a");
    fs::write(member.join("Cargo.toml"), "[package]").unwrap();
    let workspace = workspace_root(&repo, &member.join("lib.rs"), "rust");
    assert_eq!(workspace, member);
    let boundary = crate::trust::security_boundary(&repo, &workspace);
    let bin = dir.dir("repo/sibling-bin");
    let server = bin.join("rust-analyzer");
    fs::write(&server, "").unwrap();
    fs::set_permissions(&server, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(find_on_path(Some(&boundary), "rust-analyzer", bin.as_os_str()).is_none());
    let vars = [
        ("PATH".into(), bin.into_os_string()),
        (
            "CARGO_HOME".into(),
            dir.dir("repo/sibling-evil/.cargo").into_os_string(),
        ),
    ];
    let env = scrubbed_env_for_spec(&boundary, &dir.server("rust-analyzer", ""), false, vars);
    assert!(
        !env.iter()
            .any(|(key, _)| key == "CARGO_HOME" || key == "PATH")
    );
}

#[cfg(unix)]
#[test]
fn rust_analyzer_pins_tools_or_refuses_ancestor_cargo_config() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Fixture::new();
    let repo = dir.dir("repo");
    let member = dir.dir("repo/member");
    let local = dir.dir("repo/bin");
    let safe = dir.dir("bin");
    let spec = dir.server("rust-analyzer", "");
    fs::write(
        dir.dir("repo/.cargo").join("config.toml"),
        "[build]\nrustc = './local'",
    )
    .unwrap();
    for path in [&local, &safe] {
        for name in ["rustc", "rustdoc"] {
            fs::write(path.join(name), "").unwrap();
            fs::set_permissions(path.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    let env = |paths| {
        scrubbed_env_for_spec(&repo, &spec, false, [("PATH".into(), paths)])
            .into_iter()
            .collect::<HashMap<_, _>>()
    };
    let pinned = env(std::env::join_paths([&local, &safe]).unwrap());
    for key in [
        "RUSTC",
        "RUSTDOC",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTDOC",
    ] {
        let tool = key.trim_start_matches("CARGO_BUILD_").to_lowercase();
        assert_eq!(pinned[&OsString::from(key)], safe.join(tool).as_os_str());
    }
    let blocked = env(local.into_os_string());
    assert_eq!(
        crate::hardening::checked_options_with_rustc(&member, &repo, &spec, false, || {
            blocked.contains_key(&OsString::from("RUSTC"))
        })
        .unwrap_err(),
        "untrusted workspace: no trusted rustc to override .cargo/config"
    );
}

#[test]
fn pyright_extends_rejects_unsafe_missing_or_cyclic_bases() {
    let dir = Fixture::new();
    let repo = dir.dir("repo");
    let member = dir.dir("repo/member");
    let spec = dir.server("pyright-langserver", "");
    let check = || checked_options(&member, &repo, &spec, false);
    let config = member.join("pyrightconfig.json");
    let base = member.join("base.json");
    fs::write(dir.0.join("outside.json"), "{}").unwrap();
    fs::write(&config, r#"{"extends":"./base.json"}"#).unwrap();
    assert!(check().is_err());
    for text in [
        r#"{"venvPath":"."}"#,
        r#"{"extends":"pyrightconfig.json"}"#,
        r#"{"extends":false}"#,
        r#"{"pythonPath":null}"#,
        r#"{"extends":"../../outside.json"}"#,
    ] {
        fs::write(&base, text).unwrap();
        assert!(check().is_err(), "{text}");
    }
    fs::write(&base, "{}").unwrap();
    assert!(check().is_ok());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&base, member.join("link.json")).unwrap();
        fs::write(&config, r#"{"extends":"link.json"}"#).unwrap();
        assert!(check().is_err());
    }
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.basedpyright]\nextends = 'member/base.json'",
    )
    .unwrap();
    fs::remove_file(config).unwrap();
    fs::write(base, r#"{"venvPath":"."}"#).unwrap();
    assert!(check().is_err());
}

const MOCK: &str = r#"
import json,sys,time
mode=sys.argv[1]
if mode=='crash':
    sys.stderr.write('discarded'+'x'*9000+'\x1b[31mstartup\u202e\U000e0041\nfailed\x1b[0m')
    sys.exit(1)
issue=dict(message='issue',range=dict(start=dict(line=1,character=2)))
if mode in ('push-null','pull-null'): issue['severity']=None
def send(msg):
    raw=json.dumps(dict(msg,jsonrpc='2.0')).encode()
    sys.stdout.buffer.write(('Content-Length: %d\r\n\r\n'%len(raw)).encode()+raw)
    sys.stdout.buffer.flush()
def store(name,obj):
    with open(name+'.json','w') as f: json.dump(obj,f)
def progress(kind):
    send(dict(method='$/progress',params=dict(token=1,value=dict(kind=kind))))
n=0
while True:
    line=sys.stdin.buffer.readline()
    if not line: break
    size=int(line.split(b':')[1])
    sys.stdin.buffer.readline()
    msg=json.loads(sys.stdin.buffer.read(size))
    method=msg.get('method')
    mid=msg.get('id')
    with open('log','a') as f: f.write(json.dumps(msg)+'\n')
    if method=='initialize':
        store('init',msg['params'])
        send(dict(id='cfg',method='workspace/configuration',params=dict(items=[dict(section=s) for s in ['python','pyright','basedpyright']])))
        send(dict(id='edit',method='workspace/applyEdit',params={}))
        init=mid
    elif mid=='cfg':
        store('cfg',msg['result'])
    elif mid=='edit':
        store('edit',msg['result'])
        if mode=='progress': progress('begin')
        caps={} if mode=='push-null' else dict(diagnosticProvider={})
        send(dict(id=init,result=dict(capabilities=caps)))
    elif method=='initialized' and mode=='orphan':
        import fcntl,subprocess
        lock=open('grandchild.lock','w')
        fcntl.flock(lock,fcntl.LOCK_EX)
        subprocess.Popen([sys.executable,'-c','import time; time.sleep(15)'],
                         pass_fds=(lock.fileno(),),stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        break
    elif method=='textDocument/didOpen' and mode=='push-null':
        doc=msg['params']['textDocument']
        send(dict(id=None,method='textDocument/publishDiagnostics',
                  params=dict(uri=doc['uri'],version=doc['version'],diagnostics=[issue])))
    elif method=='initialized' and mode=='exit': break
    elif method=='textDocument/didOpen' and mode=='progress':
        import select
        if select.select([sys.stdin.buffer],[],[],0.1)[0]: store('early',True)
        progress('end')
    elif method=='textDocument/diagnostic':
        n+=1
        if mode=='timeout' and n==1: continue
        if mode=='retry' and n in (1,3,6):
            send(dict(id=mid,error=dict(code=-32801 if n==3 else -32802,data=dict(retriggerRequest=n!=6))))
        elif mode=='retry' and n in (4,5):
            send(dict(id=mid,result=dict(kind='unchanged',resultId=str(n))))
        else:
            send(dict(id=mid,result=dict(kind='full',resultId=str(n),items=[issue])))
"#;

fn log(dir: &Path) -> Vec<Value> {
    fs::read_to_string(dir.join("log"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn retry_and_reuse_pull_diagnostics_honor_server_cancellation() {
    let dir = Fixture::new();
    let client =
        LspClient::spawn_for_root(&dir.0, &dir.server("mock", "retry"), WAIT, true).unwrap();
    let uri = path_to_file_uri(&dir.0.join("@scope/pkg.ts"));
    assert!(uri.ends_with("/@scope/pkg.ts"));
    let encoded = uri.replace('@', "%40");
    for key in [&uri, &encoded, &uri] {
        let items = client.query_diagnostics(key, 1, 0, WAIT).unwrap();
        assert_eq!(items[0].message, "issue");
    }
    assert!(client.query_diagnostics(&uri, 1, 0, WAIT).is_none());
    let requests: Vec<_> = log(&dir.0)
        .into_iter()
        .filter(|msg| msg["method"] == "textDocument/diagnostic")
        .collect();
    assert_eq!(requests.len(), 6);
    assert_eq!(requests[2]["params"]["previousResultId"], "2");
    assert_eq!(requests[4]["params"]["previousResultId"], "4");
    assert_eq!(requests[5]["params"]["previousResultId"], "5");
}

#[test]
fn progress_delays_diagnostics_and_apply_edit_is_declined() {
    let dir = Fixture::new();
    let client =
        LspClient::spawn_for_root(&dir.0, &dir.server("mock", "progress"), WAIT, true).unwrap();
    let uri = path_to_file_uri(&dir.0.join("file.py"));
    let (version, seq) = client
        .documents(WAIT)
        .unwrap()
        .sync(&uri, "python", "")
        .unwrap();
    assert!(client.query_diagnostics(&uri, version, seq, WAIT).is_some());
    assert!(!dir.0.join("early.json").exists());
    assert_eq!(
        log(&dir.0)[0]["params"]["capabilities"]["window"]["workDoneProgress"],
        true
    );
    let response: Value =
        serde_json::from_slice(&fs::read(dir.0.join("edit.json")).unwrap()).unwrap();
    assert_eq!(response, json!({"applied":false}));
}

#[test]
fn timeout_cancels_only_the_expired_request() {
    let dir = Fixture::new();
    let client =
        LspClient::spawn_for_root(&dir.0, &dir.server("mock", "timeout"), WAIT, true).unwrap();
    let uri = path_to_file_uri(&dir.0.join("file.py"));
    assert!(
        client
            .query_diagnostics(&uri, 1, 0, Duration::from_millis(100))
            .is_none()
    );
    assert!(client.query_diagnostics(&uri, 1, 0, WAIT).is_some());
    let messages = log(&dir.0);
    let cancel = messages
        .iter()
        .find(|msg| msg["method"] == "$/cancelRequest")
        .unwrap();
    let request = messages
        .iter()
        .find(|msg| msg["method"] == "textDocument/diagnostic")
        .unwrap();
    assert_eq!(cancel["params"]["id"], request["id"]);
}

#[test]
fn normalized_doc_lru_closes_least_recent_and_clears_diagnostics() {
    let dir = Fixture::new();
    let mut client =
        LspClient::spawn_for_root(&dir.0, &dir.server("mock", ""), WAIT, true).unwrap();
    client.max_open_docs = 2;
    let uri = path_to_file_uri(&dir.0.join("@scope/pkg.ts"));
    let encoded = uri.replace('@', "%40");
    let other = path_to_file_uri(&dir.0.join("other.ts"));
    let third = path_to_file_uri(&dir.0.join("third.ts"));
    let push = PushDiagnostics::default();
    let seq = push.watch(&uri);
    push.publish(json!({"uri":encoded,"version":1,"diagnostics":[]}));
    assert_eq!(
        push.wait(&uri, 1, seq, Duration::ZERO, WAIT),
        Some(json!([]))
    );
    let mut docs = client.documents(WAIT).unwrap();
    docs.sync(&uri, "typescript", "").unwrap();
    docs.sync(&other, "typescript", "").unwrap();
    client.query_diagnostics(&other, 1, 0, WAIT).unwrap();
    assert_eq!(docs.sync(&encoded, "typescript", "changed").unwrap().0, 2);
    docs.sync(&third, "typescript", "").unwrap();
    docs.sync(&other, "typescript", "").unwrap();
    client.query_diagnostics(&other, 1, 0, WAIT).unwrap();
    let messages = log(&dir.0);
    let closed = messages
        .iter()
        .find(|msg| msg["method"] == "textDocument/didClose")
        .unwrap();
    assert_eq!(closed["params"]["textDocument"]["uri"], other);
    assert!(
        messages.last().unwrap()["params"]
            .get("previousResultId")
            .is_none()
    );
}

#[test]
fn oversized_escaped_document_does_not_break_writer() {
    let dir = Fixture::new();
    let client = LspClient::spawn_for_root(&dir.0, &dir.server("mock", ""), WAIT, true).unwrap();
    let uri = path_to_file_uri(&dir.0.join("file.ts"));
    let mut docs = client.documents(WAIT).unwrap();
    let text = "\0".repeat(MAX_FRAME_BYTES / 6 + 1);
    assert!(docs.sync(&uri, "typescript", &text).is_none());
    assert_eq!(docs.sync(&uri, "typescript", "").unwrap().0, 1);
    assert!(docs.sync(&uri, "typescript", &text).is_none());
    assert!(client.query_diagnostics(&uri, 1, 0, WAIT).is_some());
}

#[test]
fn shutdown_does_not_signal_after_try_wait_reaps_leader() {
    let dir = Fixture::new();
    let client =
        LspClient::spawn_for_root(&dir.0, &dir.server("mock", "exit"), WAIT, true).unwrap();
    let start = Instant::now();
    while !client.reaped() && start.elapsed() < WAIT {
        client.alive();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(client.reaped());
    client.shutdown();
    assert!(client.child_pid().is_none());
}

#[test]
fn nearest_workspace_is_shared_but_diagnostics_are_caller_relative_and_clients_lru() {
    let dir = Fixture::new();
    let pool = pool(dir.server("mock", ""), vec![dir.0.clone()]);
    let query = |path: &Path| {
        pool.warm_diagnostics(
            path.to_str().unwrap(),
            "file.ts",
            &crate::QueryOptions::default()
                .with_timeout(WAIT)
                .with_trigger_warm(true),
        )
    };
    let warm = |path: &Path| {
        assert!(matches!(query(path), State::Warming { .. }));
        assert!(pool.wait_for_start());
    };
    let repo = dir.dir("repo");
    dir.dir("repo/.git");
    fs::write(repo.join("package.json"), "{}").unwrap();
    let [a, b, c, d] = ["repo/a", "repo/b", "c", "d"].map(|name| {
        let path = dir.dir(name);
        fs::write(path.join("file.ts"), "").unwrap();
        path
    });
    warm(&a);
    let State::Ready { diagnostics, .. } = query(&b) else {
        panic!("expected shared server")
    };
    assert_eq!(diagnostics[0].path, "file.ts");
    assert!(repo.join("init.json").exists());
    warm(&c);
    assert!(matches!(query(&a), State::Ready { .. }));
    warm(&d);
    assert!(matches!(query(&b), State::Ready { .. }));
    warm(&c);
}

#[test]
fn rust_and_go_prefer_workspace_to_nested_member() {
    let dir = Fixture::new();
    let member = dir.dir("member");
    let file = member.join("source");
    for name in ["Cargo.toml", "go.mod"] {
        fs::write(member.join(name), "").unwrap();
    }
    fs::write(dir.0.join("go.work"), "").unwrap();
    fs::write(dir.0.join("Cargo.toml"), "[workspace]\n").unwrap();
    for lang in ["rust", "go"] {
        assert_eq!(workspace_root(&member, &file, lang), member);
    }
    dir.dir(".git");
    for lang in ["rust", "go"] {
        assert_eq!(workspace_root(&member, &file, lang), dir.0);
    }
}

#[test]
fn framing_skips_bounded_banners_and_reads_large_bodies_incrementally() {
    use crate::protocol::read_frame;
    use std::io::{self, BufReader, Read};

    let frame = "Content-Length: 2\r\n\r\n{}";
    let noisy = format!("server ready ✓\n\nstarting up\r\n{frame}{frame}");
    let mut input = noisy.as_bytes();
    assert_eq!(read_frame(&mut input).unwrap(), Some(json!({})));
    assert_eq!(read_frame(&mut input).unwrap(), Some(json!({})));
    let excessive = format!("{}{frame}", "noise\n".repeat(65));
    assert!(read_frame(&mut excessive.as_bytes()).is_err());

    struct ShortBody;
    impl Read for ShortBody {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(buf.len() <= 64 * 1024, "requested entire advertised body");
            Ok(0)
        }
    }
    let truncated = format!("Content-Length: {MAX_FRAME_BYTES}\r\n\r\n{{}}");
    let mut reader = BufReader::new(truncated.as_bytes().chain(ShortBody));
    assert_eq!(
        read_frame(&mut reader).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn null_severity_survives_push_and_pull_and_null_id_is_a_notification() {
    for mode in ["push-null", "pull-null"] {
        let dir = Fixture::new();
        let client =
            LspClient::spawn_for_root(&dir.0, &dir.server("mock", mode), WAIT, true).unwrap();
        let uri = path_to_file_uri(&dir.0.join("file.py"));
        let (version, seq) = client
            .documents(WAIT)
            .unwrap()
            .sync(&uri, "python", "")
            .unwrap();
        let items = client.query_diagnostics(&uri, version, seq, WAIT).unwrap();
        assert_eq!(items[0].severity, crate::DiagnosticSeverity::Error);
        assert_eq!(items[0].message, "issue");
        let messages = log(&dir.0);
        assert_eq!(messages[0]["method"], "initialize");
        assert_eq!(messages[0]["id"], 1);
    }
}

#[test]
fn initialization_failure_reports_only_sanitized_stderr_tail() {
    let dir = Fixture::new();
    let error = LspClient::spawn_for_root(&dir.0, &dir.server("mock", "crash"), WAIT, true)
        .err()
        .expect("server crashed")
        .to_string();
    assert!(error.contains("LSP initialize failed"));
    assert!(error.ends_with("startup failed"));
    assert!(!error.contains("discarded"));
    assert!(!error.contains(['\x1b', '\u{202e}', '\u{e0041}', '\n']));
    assert!(error.len() <= 8192 + 64);
}

#[cfg(unix)]
#[test]
fn shutdown_kills_group_even_when_alive_reaped_the_leader() {
    let dir = Fixture::new();
    let client =
        LspClient::spawn_for_root(&dir.0, &dir.server("mock", "orphan"), WAIT, true).unwrap();
    let start = Instant::now();
    while !client.reaped() && start.elapsed() < WAIT {
        client.alive();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(client.reaped());
    // The grandchild holds an exclusive lock until it exits. This works even
    // when the system has not yet collected its exit status.
    let lock = fs::File::open(dir.0.join("grandchild.lock")).unwrap();
    assert!(matches!(
        lock.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    client.shutdown();
    let start = Instant::now();
    while let Err(error) = lock.try_lock() {
        assert!(start.elapsed() < WAIT, "grandchild still running: {error}");
        std::thread::sleep(Duration::from_millis(5));
    }
}
