//! Foreground, single-user server. Each connection carries one JSON line.
use std::fs::{self, File, Metadata};
use std::io::{self, BufReader, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use toshi_lsp::WarmLspPool;
use toshi_lsp::peer_cred::{current_euid, verify_peer_same_user};

use crate::{Args, query};

fn default_path() -> io::Result<PathBuf> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".cache"))
        })
        .ok_or_else(|| io::Error::other("set --socket or a runtime directory"))?;
    Ok(dir.join("toshi-lsp/daemon.sock"))
}

fn private_dir(path: &Path) -> io::Result<&Path> {
    if path.as_os_str().as_encoded_bytes().len() >= 104 || path.file_name().is_none() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid or too long socket path",
        ));
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() || meta.uid() != current_euid() || meta.mode() & 0o777 != 0o700 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "socket directory must be owned by you and mode 0700",
        ));
    }
    Ok(dir)
}

fn socket_meta(path: &Path) -> io::Result<Metadata> {
    let meta = path.symlink_metadata()?;
    if !meta.file_type().is_socket() || meta.uid() != current_euid() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "not a user-owned socket",
        ));
    }
    Ok(meta)
}

struct Socket<'a> {
    path: &'a Path,
    original: Metadata,
}

impl Drop for Socket<'_> {
    fn drop(&mut self) {
        if let Ok(now) = socket_meta(self.path)
            && (now.dev(), now.ino()) == (self.original.dev(), self.original.ino())
        {
            let _ = fs::remove_file(self.path);
        }
    }
}

fn bind(path: &Path) -> io::Result<(UnixListener, Socket<'_>)> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    // Serialize stale socket recovery with other starters in this directory.
    let directory = File::open(private_dir(path)?)?;
    directory.try_lock().map_err(io::Error::other)?;
    match socket_meta(path) {
        Ok(original) => match UnixStream::connect(path) {
            Ok(stream) => {
                verify_peer_same_user(&stream)?;
                return Err(ErrorKind::AddrInUse.into());
            }
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => drop(Socket { path, original }),
            Err(e) => return Err(e),
        },
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    let guard = Socket {
        path,
        original: socket_meta(path)?,
    };
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok((listener, guard))
}

fn read(stream: &UnixStream) -> io::Result<Value> {
    let line = query::read_line(&mut BufReader::new(stream))?.ok_or(ErrorKind::UnexpectedEof)?;
    Ok(serde_json::from_slice(&line)?)
}

pub fn request(path: &Path, method: &str, params: Value) -> io::Result<Value> {
    private_dir(path)?;
    let metadata = socket_meta(path)?;
    if metadata.mode() & 0o777 != 0o600 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let mut stream = UnixStream::connect(path)?;
    verify_peer_same_user(&stream)?;
    let timeout = Duration::from_millis(params["timeout_ms"].as_u64().unwrap_or(5000))
        + Duration::from_secs(5);
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    writeln!(
        stream,
        "{}",
        json!({"id":1, "method":method, "params":params})
    )?;
    let mut response = read(&stream)?;
    if response["id"] != 1 || response["ok"] != true {
        return Err(io::Error::other(
            response["error"]["message"]
                .as_str()
                .unwrap_or("daemon request failed")
                .to_owned(),
        ));
    }
    Ok(response["result"].take())
}

struct Server<'a> {
    pool: WarmLspPool,
    path: &'a Path,
    started: Instant,
    active: Instant,
}

impl Server<'_> {
    fn handle(&mut self, stream: &mut UnixStream) -> io::Result<bool> {
        verify_peer_same_user(stream)?;
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let req = read(stream)?;
        let method = req["method"].as_str().unwrap_or_default();
        let result = match method {
            "ping" => Ok(json!("pong")),
            "status" => {
                let status = self.pool.status();
                Ok(
                    json!({"running":true,"pid":std::process::id(),"socket":self.path,
                    "uptime_secs":self.started.elapsed().as_secs(),"idle_secs":self.active.elapsed().as_secs(),
                    "clients":status.clients,"warming":status.warming}),
                )
            }
            "stop" => Ok(json!({"running":false})),
            _ => query::execute(&self.pool, method, &req["params"]),
        };
        let response = match result {
            Ok(value) => json!({"id":req["id"],"ok":true,"result":value}),
            Err(reason) => {
                json!({"id":req["id"],"ok":false,"error":{"code":"invalid_request","message":reason}})
            }
        };
        self.active = Instant::now();
        writeln!(stream, "{response}")?;
        Ok(method == "stop")
    }
}

pub fn run(args: &Args) -> io::Result<()> {
    let path = match &args.socket {
        Some(path) => path.clone(),
        None => default_path()?,
    };
    let action = args.words.get(1).map(String::as_str).unwrap_or("start");
    if action != "start" {
        let response = request(&path, action, json!({}))?;
        if action == "stop" {
            let start = Instant::now();
            while path.try_exists()? {
                if start.elapsed() >= Duration::from_secs(10) {
                    return Err(ErrorKind::TimedOut.into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        println!("{response}");
        return Ok(());
    }

    let (listener, _guard) = bind(&path)?;
    let idle = args.idle.unwrap_or(Duration::from_secs(600));
    let now = Instant::now();
    let mut server = Server {
        pool: args.pool(),
        path: &path,
        started: now,
        active: now,
    };
    while server.active.elapsed() < idle {
        match listener.accept() {
            Ok((mut stream, _)) => match server.handle(&mut stream) {
                Ok(true) => break,
                Ok(false) => (),
                Err(err) => eprintln!("toshi-lsp: rejected request: {err}"),
            },
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    server.pool.shutdown();
    Ok(())
}
