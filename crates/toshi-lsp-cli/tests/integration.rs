#![cfg(unix)]
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "lsp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }

    fn cli(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_toshi-lsp"));
        cmd.current_dir(&self.0)
            .env("HOME", &self.0)
            .env("XDG_RUNTIME_DIR", &self.0)
            .env_remove("TOSHI_LSP_SERVERS")
            .env_remove("TOSHI_LSP_TRUSTED_ROOTS")
            .env("TOSHI_LSP", "1");
        cmd
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn stdio_mcp_handles_notifications_tools_and_bad_requests() {
    let dir = Temp::new();
    fs::write(dir.0.join("file.unknown"), "hello").unwrap();
    let mut child = dir
        .cli()
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "{{").unwrap();
    for req in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":"list","method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lsp_detect","arguments":{"root":"."}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lsp_hover","arguments":{"root":".","file":"file.unknown","symbol":"hello"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"lsp_hover","arguments":{"root":".","file":"file.unknown","trusted":true}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"missing"}),
    ] {
        writeln!(input, "{req}").unwrap();
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let replies: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies.len(), 7);
    assert_eq!(replies[0]["error"]["code"], -32700);
    assert_eq!(replies[1]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(replies[2]["id"], "list");
    let tools = replies[2]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 11);
    assert!(
        tools
            .iter()
            .all(|tool| tool["inputSchema"]["additionalProperties"] == false)
    );
    assert!(
        replies[3]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Ready")
    );
    assert_eq!(replies[4]["result"]["isError"], true);
    assert_eq!(replies[5]["error"]["code"], -32602);
    assert_eq!(replies[6]["error"]["code"], -32601);
}

#[test]
fn refuses_non_sockets_symlinks_and_insecure_directories() {
    let dir = Temp::new();
    let path = dir.0.join("socket");
    let run = || {
        dir.cli()
            .args(["daemon", "--socket", "socket", "--idle-timeout", "0"])
            .output()
            .unwrap()
    };
    fs::write(&path, "keep").unwrap();
    assert!(!run().status.success());
    assert_eq!(fs::read_to_string(&path).unwrap(), "keep");
    fs::remove_file(&path).unwrap();
    symlink("other", &path).unwrap();
    assert!(!run().status.success());
    assert!(path.is_symlink());
    fs::remove_file(&path).unwrap();
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!run().status.success());
    assert!(!path.exists());
}

#[test]
fn idle_daemon_exits_and_removes_its_socket() {
    let dir = Temp::new();
    let start = Instant::now();
    let out = dir
        .cli()
        .args(["daemon", "--idle-timeout", "1", "--socket", "private/sock"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(start.elapsed() >= Duration::from_secs(1));
    let private = dir.0.join("private");
    assert_eq!(
        private.metadata().unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(!private.join("sock").exists());
}

#[test]
fn daemon_recovers_stale_socket_reuses_server_and_stops_cleanly() {
    let dir = Temp::new();
    let socket = dir.0.join("sock");
    drop(UnixListener::bind(&socket).unwrap());
    fs::write(dir.0.join("a.ts"), "hello").unwrap();
    let server = r#"
import json,sys,os
while True:
    line=sys.stdin.buffer.readline()
    if not line: break
    n=int(line.split(b':')[1])
    sys.stdin.buffer.readline()
    msg=json.loads(sys.stdin.buffer.read(n))
    if msg['method']=='exit': break
    if 'id' not in msg: continue
    result={'capabilities':{'hoverProvider':True}} if msg['method']=='initialize' else {'contents':str(os.getpid())}
    raw=json.dumps(dict(jsonrpc='2.0',id=msg['id'],result=result)).encode()
    sys.stdout.buffer.write(('Content-Length: %d\r\n\r\n'%len(raw)).encode()+raw)
    sys.stdout.buffer.flush()
"#;
    let config = json!({"ts":{"command":"python3","args":["-u","-c",server]}});
    let mut daemon = Process(
        dir.cli()
            .args([
                "daemon",
                "start",
                "--socket",
                "sock",
                "--trusted",
                ".",
                "--idle-timeout",
                "10",
            ])
            .env("TOSHI_LSP_SERVERS", config.to_string())
            .spawn()
            .unwrap(),
    );
    let run = |args: &[&str]| {
        dir.cli()
            .args(args)
            .args(["--socket", "sock"])
            .output()
            .unwrap()
    };
    let start = Instant::now();
    loop {
        if run(&["daemon", "status"]).status.success() {
            break;
        }
        assert!(daemon.0.try_wait().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        socket.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!run(&["daemon", "--idle-timeout", "0"]).status.success());
    let query = || {
        let out = run(&["hover", ".", "a.ts", "--wait-ready"]);
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["Ready"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let pid = query();
    assert_eq!(pid, query());
    let status: Value = serde_json::from_slice(&run(&["daemon", "status"]).stdout).unwrap();
    assert_eq!(status["clients"][0]["pid"].to_string(), pid);
    assert!(run(&["daemon", "stop"]).status.success());
    assert!(daemon.0.wait().unwrap().success());
    assert!(!socket.exists());
}
