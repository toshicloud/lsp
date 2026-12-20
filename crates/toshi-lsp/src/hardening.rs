//! Child environment, initialization policy and process isolation.
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};
#[cfg(target_os = "linux")]
use std::{
    sync::{Mutex, PoisonError, mpsc},
    thread,
};

use crate::detect::{ServerSpec, TrustPolicy, bare_command, find_on_path, find_on_path_outside};
use crate::trust::{
    outside, pyright_safe, pyright_safe_in, rust_cargo_config_safe, rust_project_safe,
};
use serde_json::{Value, json};

/// Explicit safe allowlist of environment variables forwarded to spawned LSP servers.
/// Never forward secrets, cloud credentials, `SSH_AUTH_SOCK`, `TOSHI_*`, `RUSTC_WRAPPER`,
/// `RUSTC_WORKSPACE_WRAPPER`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `PYTHON*`, or proxies.
const ALLOWED_EXACT_ENV: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LC_COLLATE",
    "LC_MONETARY",
    "LC_NUMERIC",
    "LC_TIME",
    "TERM",
];

const ALLOWED_TOOLCHAIN_DIRS: &[&str] = &[
    "RUSTUP_HOME",
    "CARGO_HOME",
    "VIRTUAL_ENV",
    "GOMODCACHE",
    "GOCACHE",
    "GOROOT",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "TMPDIR",
];

pub(crate) fn is_safe_toolchain_dir(root: &Path, value: &OsStr) -> bool {
    let path = Path::new(value);
    value
        .to_str()
        .is_some_and(|s| !s.chars().any(char::is_control))
        && path.is_absolute()
        && !path.components().any(|c| c == Component::ParentDir)
        && outside(root, path)
}

fn safe_dirs<'a>(
    root: &'a Path,
    name: &'a str,
    value: &'a OsStr,
) -> impl Iterator<Item = PathBuf> + 'a {
    std::env::split_paths(value).filter(move |dir| {
        is_safe_toolchain_dir(root, dir.as_os_str()) && (name != "PATH" || dir.is_dir())
    })
}

pub(crate) fn scrubbed_env(
    root: &Path,
    inherited: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    inherited
        .into_iter()
        .filter_map(|(key, value)| {
            let name = key.to_str()?;
            if matches!(
                name,
                "PATH" | "NODE_PATH" | "GOPATH" | "XDG_CONFIG_DIRS" | "XDG_DATA_DIRS"
            ) {
                let paths = std::env::join_paths(safe_dirs(root, name, &value)).ok()?;
                return (!paths.is_empty()).then_some((key, paths));
            }
            (ALLOWED_EXACT_ENV.contains(&name)
                || (ALLOWED_TOOLCHAIN_DIRS.contains(&name) && is_safe_toolchain_dir(root, &value)))
            .then_some((key, value))
        })
        .collect()
}

fn matches_server(spec: &ServerSpec, name: &str) -> bool {
    spec.id.eq_ignore_ascii_case(name)
        || Path::new(&spec.command)
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|cmd| {
                let lower = cmd.to_ascii_lowercase();
                lower.strip_suffix(".exe").unwrap_or(&lower) == name
            })
}

pub(crate) fn is_rust_analyzer(spec: &ServerSpec) -> bool {
    matches_server(spec, "rust-analyzer") || spec.language_id.eq_ignore_ascii_case("rust")
}

pub(crate) fn is_ts_server(spec: &ServerSpec) -> bool {
    matches_server(spec, "typescript-language-server") || matches_server(spec, "vtsls")
}

pub(crate) fn configuration_section(spec: &ServerSpec) -> Option<&'static str> {
    if is_rust_analyzer(spec) {
        Some("rust-analyzer")
    } else if matches_server(spec, "gopls") {
        Some("gopls")
    } else if matches_server(spec, "vtsls") {
        Some("vtsls")
    } else if matches_server(spec, "ty") {
        Some("ty")
    } else {
        None
    }
}

pub(crate) fn is_pyright(spec: &ServerSpec) -> bool {
    matches_server(spec, "pyright-langserver") || matches_server(spec, "basedpyright-langserver")
}

pub(crate) fn scrubbed_env_for_spec(
    root: &Path,
    spec: &ServerSpec,
    trusted: bool,
    inherited: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    let mut vars = scrubbed_env(root, inherited);
    if is_rust_analyzer(spec) {
        for (name, key) in [("rustc", "RUSTC"), ("rustdoc", "RUSTDOC")] {
            if let Some((_, paths)) = vars.iter().find(|(k, _)| k == "PATH")
                && let Some(path) = find_on_path(Some(root), name, paths)
            {
                vars.push((key.into(), path.clone().into_os_string()));
                vars.push((format!("CARGO_BUILD_{key}").into(), path.into_os_string()));
            }
        }
        for key in [
            "CARGO_BUILD_RUSTC_WRAPPER",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
        ] {
            vars.push((key.into(), OsString::new()));
        }
    }
    if !trusted && is_rust_analyzer(spec) {
        for (key, value) in [
            ("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", ""),
            ("CARGO_NET_OFFLINE", "true"),
            ("RUSTUP_AUTO_INSTALL", "0"),
        ] {
            vars.push((key.into(), value.into()));
        }
    }
    if is_pyright(spec)
        || spec.language_id == "python"
        || matches_server(spec, "python")
        || matches_server(spec, "python3")
    {
        vars.push(("PYTHONSAFEPATH".into(), "1".into()));
        vars.push(("PYTHONNOUSERSITE".into(), "1".into()));
    }
    if matches_server(spec, "ty") {
        vars.push(("TY_UV".into(), "off".into()));
    }
    if matches_server(spec, "gopls") {
        for (k, v) in [
            ("GOTOOLCHAIN", "local"),
            ("GOPROXY", "off"),
            ("GOSUMDB", "off"),
            ("CGO_ENABLED", "0"),
            ("GOVCS", "all:off"),
            ("GOENV", "off"),
            ("GOMEMLIMIT", "2GiB"),
        ] {
            vars.push((k.into(), v.into()));
        }
    }
    vars
}

fn merge_json_object(base: &mut Value, override_val: &Value) {
    match (base, override_val) {
        (Value::Object(base_map), Value::Object(over_map)) => {
            for (key, value) in over_map {
                match base_map.get_mut(key) {
                    Some(existing) if existing.is_object() && value.is_object() => {
                        merge_json_object(existing, value);
                    }
                    _ => {
                        base_map.insert(key.clone(), value.clone());
                    }
                }
            }
        }
        (base_slot, other) => *base_slot = other.clone(),
    }
}

fn rust_defaults() -> Value {
    json!({"cargo":{"buildScripts":{"enable":false}}, "procMacro":{"enable":false},
           "cachePriming":{"enable":false}, "checkOnSave":false, "check":{"command":""}})
}

pub(crate) fn initialization_options(spec: &ServerSpec) -> Option<Value> {
    let mut opts = if is_rust_analyzer(spec) {
        rust_defaults()
    } else if is_ts_server(spec) {
        json!({"plugins":[]})
    } else if matches_server(spec, "gopls") {
        json!({"directoryFilters":["-**/node_modules","-**/.git","-**/target"]})
    } else {
        return spec.initialization_options.clone();
    };
    if let Some(user) = &spec.initialization_options {
        merge_json_object(&mut opts, user);
    }
    Some(opts)
}

fn trusted_file(root: &Path, path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() || path.starts_with(root) || !outside(root, path) {
        return None;
    }
    let real = path.canonicalize().ok()?;
    (real.is_file() && outside(root, &real)).then_some(real)
}

const GLOBAL_TS: &str = "../lib/node_modules/typescript/lib/tsserver.js";

pub(crate) fn find_trusted_tsserver(root: &Path, spec: &ServerSpec) -> Option<PathBuf> {
    if let Some(command) = trusted_file(root, Path::new(&spec.command))
        && let Some(dir) = command.parent()
    {
        for path in [
            GLOBAL_TS,
            "../node_modules/typescript/lib/tsserver.js",
            "../../typescript/lib/tsserver.js",
        ] {
            if let Some(file) = trusted_file(root, &dir.join(path)) {
                return Some(file);
            }
        }
    }
    for name in ["tsserver", "tsc"] {
        if let Some(command) = find_on_path_outside(root, name)
            && let Ok(real) = command.canonicalize()
            && let Some(dir) = real.parent()
        {
            for path in ["tsserver.js", "../lib/tsserver.js", GLOBAL_TS] {
                if let Some(file) = trusted_file(root, &dir.join(path)) {
                    return Some(file);
                }
            }
        }
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in safe_dirs(root, "PATH", &path).chain(["/usr/bin".into(), "/usr/local/bin".into()]) {
        for path in [GLOBAL_TS, "node_modules/typescript/lib/tsserver.js"] {
            if let Some(file) = trusted_file(root, &dir.join(path)) {
                return Some(file);
            }
        }
    }
    None
}

pub(crate) fn checked_options(
    root: &Path,
    security_root: &Path,
    spec: &ServerSpec,
    trusted: bool,
) -> Result<Option<Value>, &'static str> {
    checked_options_with_rustc(root, security_root, spec, trusted, || {
        find_on_path_outside(security_root, "rustc").is_some()
    })
}

pub(crate) fn checked_options_with_rustc(
    root: &Path,
    security_root: &Path,
    spec: &ServerSpec,
    trusted: bool,
    has_rustc: impl FnOnce() -> bool,
) -> Result<Option<Value>, &'static str> {
    if crate::detect::query_driver(&spec.args) {
        return Err("server query drivers are disabled");
    }
    if matches_server(spec, "gopls")
        && spec.args.iter().any(|arg| {
            let flag = arg.split('=').next().unwrap_or_default();
            matches!(flag, "-listen" | "--listen" | "-port" | "--port")
        })
    {
        return Err("gopls must use stdio");
    }
    if !trusted {
        let command = Path::new(&spec.command);
        if !bare_command(&spec.command)
            && (!command.is_absolute() || !outside(security_root, command))
        {
            return Err("untrusted workspace: unsafe server command");
        }
        match spec.trust_policy() {
            TrustPolicy::RequiresTrust => return Err("untrusted workspace: server requires trust"),
            TrustPolicy::SafeStatic => return Ok(initialization_options(spec)),
            TrustPolicy::Hardened => (),
        }
        if is_rust_analyzer(spec) {
            if !rust_cargo_config_safe(root, security_root) {
                return Err(if has_rustc() {
                    "untrusted workspace: .cargo/config can run project tools"
                } else {
                    "untrusted workspace: no trusted rustc to override .cargo/config"
                });
            }
            if !rust_project_safe(root) {
                return Err("untrusted workspace: Rust toolchain or analyzer configuration");
            }
        }
    }
    if !trusted
        && is_pyright(spec)
        && root != security_root
        && !pyright_safe_in(root, security_root)
    {
        return Err("untrusted workspace: repo-local pyright pythonPath/venvPath");
    }
    options_with_discovery(security_root, spec, trusted, || {
        find_trusted_tsserver(security_root, spec)
    })
}

pub(crate) fn options_with_discovery(
    root: &Path,
    spec: &ServerSpec,
    trusted: bool,
    discover: impl FnOnce() -> Option<PathBuf>,
) -> Result<Option<Value>, &'static str> {
    let mut opts = initialization_options(spec);
    if is_rust_analyzer(spec) {
        let options = opts.get_or_insert(Value::Null);
        merge_json_object(
            options,
            &json!({"cachePriming":{"enable":false},"cargo":{}}),
        );
        if trusted {
            options["cargo"]["targetDir"] = json!(true);
        } else if let Some(cargo) = options["cargo"].as_object_mut() {
            cargo.remove("targetDir");
        }
    }
    if !trusted {
        if is_pyright(spec) && !pyright_safe(root) {
            return Err("untrusted workspace: repo-local pyright pythonPath/venvPath");
        }
        if is_rust_analyzer(spec) || is_ts_server(spec) {
            let opts = opts.get_or_insert(Value::Null);
            if is_rust_analyzer(spec) {
                merge_json_object(opts, &rust_defaults());
                merge_json_object(opts, &json!({"workspace":{"discoverConfig":null}}));
                opts["cargo"]["extraEnv"] = json!({});
                opts["cargo"]["extraArgs"] = json!([]);
            }
            if is_ts_server(spec) {
                let tsserver = opts["tsserver"]["path"]
                    .as_str()
                    .and_then(|path| trusted_file(root, Path::new(path)))
                    .or_else(discover)
                    .ok_or("untrusted workspace: no trusted global tsserver.js found")?;
                let path = tsserver
                    .to_str()
                    .ok_or("untrusted workspace: no trusted global tsserver.js found")?;
                merge_json_object(
                    opts,
                    &json!({
                        "plugins":[], "tsserver":{"path":path},
                        "disableAutomaticTypingAcquisition":true
                    }),
                );
            }
        }
    }
    Ok(opts)
}

#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn spawn_isolated(mut command: Command) -> io::Result<Child> {
    use std::os::unix::process::CommandExt;

    #[cfg(target_os = "linux")]
    {
        type Request = (Command, mpsc::SyncSender<io::Result<Child>>);
        static SPAWNER: Mutex<Option<mpsc::Sender<Request>>> = Mutex::new(None);

        // SAFETY: getpid takes no pointers and reads no Rust memory.
        let parent = unsafe { libc::getpid() };
        let signal = libc::c_ulong::try_from(libc::SIGKILL).unwrap_or(9);
        // SAFETY: pre_exec runs in the forked child before exec and calls only async-signal-safe
        // syscalls (setpgid, prctl, getppid, _exit) without allocating or locking.
        unsafe {
            command.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, signal, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    libc::_exit(128 + libc::SIGKILL);
                }
                Ok(())
            });
        }
        // Linux sends PR_SET_PDEATHSIG when the *forking thread* exits, not the process.
        // Delegate spawn() to a long-lived spawner thread so short-lived warmup threads exiting
        // never kill freshly spawned LSP servers.
        let (reply, answer) = mpsc::sync_channel(1);
        {
            let mut spawner = SPAWNER.lock().unwrap_or_else(PoisonError::into_inner);
            if spawner.is_none() {
                let (requests, incoming) = mpsc::channel::<Request>();
                thread::Builder::new()
                    .name("toshi-lsp-spawner".into())
                    .spawn(move || {
                        for (mut cmd, reply) in incoming {
                            let _ = reply.send(cmd.spawn());
                        }
                    })?;
                *spawner = Some(requests);
            }
            if !spawner
                .as_ref()
                .is_some_and(|requests| requests.send((command, reply)).is_ok())
            {
                *spawner = None;
                return Err(io::Error::other("LSP spawner thread stopped"));
            }
        }
        answer
            .recv()
            .unwrap_or_else(|_| Err(io::Error::other("LSP spawner thread stopped")))
    }

    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: pre_exec runs in the forked child before exec and calls only async-signal-safe
        // setpgid without allocating or locking.
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.spawn()
    }
}

#[cfg(not(unix))]
pub(crate) fn spawn_isolated(mut command: Command) -> io::Result<Child> {
    command.spawn()
}

#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn kill_process_group(child: &Child) {
    if let Ok(pgid) = libc::pid_t::try_from(child.id())
        && pgid > 0
    {
        // SAFETY: killpg takes plain integers and touches no Rust memory. Called before
        // child.wait() while the group leader PID is still unreaped and cannot be recycled.
        unsafe {
            let _ = libc::killpg(pgid, libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn kill_process_group(_child: &Child) {}
