//! Server selection by file extension and language ID.
use std::collections::BTreeMap;
use std::env;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use crate::LspServerOverride;
use serde_json::Value;

#[derive(Clone, Debug, Default)]
#[non_exhaustive]
/// Launch settings and file associations for a server.
pub struct ServerSpec {
    /// Stable server ID.
    pub id: String,
    /// Language identifier sent with opened documents.
    pub language_id: String,
    /// Executable name or absolute path.
    pub command: String,
    /// Arguments passed directly to the executable.
    pub args: Vec<String>,
    /// File extensions without leading dots.
    pub extensions: Vec<String>,
    /// Diagnostic settling time in milliseconds.
    pub debounce_ms: u64,
    /// Additional initialization settings, subject to workspace policy.
    pub initialization_options: Option<Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrustPolicy {
    // No current builtin is purely static.
    #[allow(dead_code)]
    SafeStatic,
    Hardened,
    RequiresTrust,
}

impl ServerSpec {
    pub(crate) fn trust_policy(&self) -> TrustPolicy {
        // A caller-supplied id or document language cannot vouch for a launcher.
        let Some(name) = Path::new(&self.command).file_name().and_then(OsStr::to_str) else {
            return TrustPolicy::RequiresTrust;
        };
        if self.id != name && self.id != self.command {
            return TrustPolicy::RequiresTrust;
        }
        BUILTINS
            .iter()
            .find(|server| {
                server.binary == name
                    && (self.language_id.is_empty()
                        || server
                            .extensions
                            .iter()
                            .any(|ext| language(ext) == self.language_id))
            })
            .map_or(TrustPolicy::RequiresTrust, |server| server.trust_policy)
    }

    fn for_root(mut self, root: Option<&Path>) -> Option<Self> {
        if let Some(root) = root {
            let path = Path::new(&self.command);
            if path.is_absolute() {
                if !crate::trust::outside(root, path) {
                    return None;
                }
            } else {
                if !bare_command(&self.command) {
                    return None;
                }
                self.command = find_on_path_outside(root, &self.command)?.to_str()?.into();
            }
        }
        Some(self)
    }
}

pub(crate) fn bare_command(command: &str) -> bool {
    !matches!(command, "" | "." | "..") && !command.contains(['/', '\\'])
}

pub(crate) fn language(ext: &str) -> &str {
    match ext {
        "rs" => "rust",
        "ts" | "mts" | "cts" => "typescript",
        "tsx" => "typescriptreact",
        "js" | "mjs" | "cjs" => "javascript",
        "jsx" => "javascriptreact",
        "py" | "pyi" => "python",
        "c" | "h" => "c",
        "cc" | "cpp" | "cxx" | "hh" | "hpp" => "cpp",
        other => other,
    }
}

fn strings(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect()
}

fn valid_command(command: &str, args: &[String]) -> bool {
    !query_driver(args)
        && !command.trim().is_empty()
        && !command.contains('\0')
        && !args.iter().any(|arg| arg.contains('\0'))
}

fn parse_spec(value: &Value, ext: Option<&str>) -> Option<ServerSpec> {
    let command = value["command"].as_str()?.trim();
    let mut extensions = match ext {
        Some(key) => vec![key.to_owned()],
        None => strings(&value["extensions"])?,
    };
    for key in &mut extensions {
        *key = key.trim().trim_start_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
    }
    let id = value["id"].as_str().unwrap_or(command).trim();
    if id.is_empty() || extensions.is_empty() {
        return None;
    }
    let args = match value.get("args") {
        Some(args) => strings(args)?,
        None => Vec::new(),
    };
    if !valid_command(command, &args) {
        return None;
    }
    let initialization_options = value
        .get("initializationOptions")
        .or_else(|| value.get("initialization_options"))
        .filter(|v| !v.is_null())
        .cloned();
    Some(ServerSpec {
        id: id.into(),
        command: command.into(),
        extensions,
        args,
        language_id: value["language_id"].as_str().unwrap_or_default().into(),
        debounce_ms: value["debounce_ms"].as_u64().unwrap_or(100),
        initialization_options,
    })
}

/// Parse host-provided JSON overrides by extension.
pub fn parse_server_overrides(raw: &str) -> Vec<ServerSpec> {
    match serde_json::from_str(raw) {
        Ok(Value::Object(map)) => map
            .iter()
            .filter_map(|(ext, v)| parse_spec(v, Some(ext)))
            .collect(),
        Ok(Value::Array(list)) => list.iter().filter_map(|v| parse_spec(v, None)).collect(),
        _ => Vec::new(),
    }
}

/// Translate per-language configuration into catalog entries.
pub fn specs_from_config(servers: &BTreeMap<String, LspServerOverride>) -> Vec<ServerSpec> {
    let separate_js = servers.contains_key("javascript") || servers.contains_key("js");
    servers
        .iter()
        .filter(|(_, server)| valid_command(&server.command, &server.args))
        .map(|(lang, server)| {
            let extensions: &[&str] = match lang.as_str() {
                "rust" | "rs" => &["rs"],
                "typescript" | "ts" if separate_js => &["ts", "tsx", "mts", "cts"],
                "typescript" | "ts" => &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"],
                "javascript" | "js" => &["js", "jsx", "mjs", "cjs"],
                "python" | "py" => PYRIGHT.extensions,
                "go" => &["go"],
                "c" => &["c", "h"],
                "cpp" => &["cpp", "cc", "cxx", "hh", "hpp"],
                other => &[other],
            };
            ServerSpec {
                id: format!("config:{lang}"),
                language_id: language(extensions[0]).into(),
                command: server.command.clone(),
                args: server.args.clone(),
                extensions: extensions.iter().map(|&ext| ext.into()).collect(),
                debounce_ms: 150,
                initialization_options: None,
            }
        })
        .collect()
}

pub(crate) fn find_on_path(root: Option<&Path>, name: &str, paths: &OsStr) -> Option<PathBuf> {
    env::split_paths(paths).find_map(|dir| {
        if !dir.is_absolute()
            || dir.components().any(|c| c == Component::ParentDir)
            || root
                .is_some_and(|root| !crate::hardening::is_safe_toolchain_dir(root, dir.as_os_str()))
        {
            return None;
        }
        let path = dir.join(name);
        let real = path.canonicalize().ok()?;
        if root.is_some_and(|root| {
            !crate::trust::outside(root, &path) || !crate::trust::outside(root, &real)
        }) {
            return None;
        }
        let meta = path.metadata().ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                return None;
            }
        }
        // Keep argv[0] for multicall shims such as rustup.
        meta.is_file().then_some(path)
    })
}

pub(crate) fn find_on_path_outside(root: &Path, name: &str) -> Option<PathBuf> {
    find_on_path(Some(root), name, &env::var_os("PATH")?)
}

struct BuiltinServer {
    id: &'static str,
    binary: &'static str,
    args: &'static [&'static str],
    extensions: &'static [&'static str],
    language_id: &'static str,
    root_markers: &'static [&'static str],
    debounce_ms: u64,
    trust_policy: TrustPolicy,
}

const TYPESCRIPT: BuiltinServer = BuiltinServer {
    id: "typescript-language-server",
    binary: "typescript-language-server",
    args: &["--stdio"],
    extensions: &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"],
    language_id: "typescript",
    root_markers: &["package.json", "tsconfig.json", "pnpm-workspace.yaml"],
    debounce_ms: 150,
    trust_policy: TrustPolicy::Hardened,
};

const PYRIGHT: BuiltinServer = BuiltinServer {
    id: "pyright-langserver",
    binary: "pyright-langserver",
    args: &["--stdio"],
    extensions: &["py", "pyi"],
    language_id: "python",
    root_markers: &[
        "pyrightconfig.json",
        "basedpyrightconfig.json",
        "pyproject.toml",
        "ty.toml",
        "pyrefly.toml",
    ],
    debounce_ms: 150,
    trust_policy: TrustPolicy::Hardened,
};

// First installed candidate wins within each language family.
const BUILTINS: &[BuiltinServer] = &[
    BuiltinServer {
        id: "rust-analyzer",
        binary: "rust-analyzer",
        args: &[],
        extensions: &["rs"],
        language_id: "rust",
        root_markers: &["Cargo.toml"],
        debounce_ms: 150,
        trust_policy: TrustPolicy::Hardened,
    },
    BuiltinServer {
        id: "tsgo",
        binary: "tsgo",
        args: &["--lsp", "--stdio"],
        ..TYPESCRIPT
    },
    BuiltinServer {
        id: "vtsls",
        binary: "vtsls",
        ..TYPESCRIPT
    },
    TYPESCRIPT,
    BuiltinServer {
        id: "ty",
        binary: "ty",
        args: &["server"],
        ..PYRIGHT
    },
    BuiltinServer {
        id: "pyrefly",
        binary: "pyrefly",
        args: &["lsp"],
        trust_policy: TrustPolicy::RequiresTrust,
        ..PYRIGHT
    },
    BuiltinServer {
        id: "basedpyright-langserver",
        binary: "basedpyright-langserver",
        ..PYRIGHT
    },
    PYRIGHT,
    BuiltinServer {
        id: "gopls",
        binary: "gopls",
        args: &[],
        extensions: &["go"],
        language_id: "go",
        root_markers: &["go.mod", "go.work"],
        debounce_ms: 150,
        trust_policy: TrustPolicy::Hardened,
    },
    BuiltinServer {
        id: "clangd",
        binary: "clangd",
        args: &[
            "--background-index",
            "--header-insertion=never",
            "--pch-storage=memory",
        ],
        extensions: &["c", "h", "cc", "cpp", "cxx", "hh", "hpp"],
        language_id: "cpp",
        root_markers: &["compile_commands.json"],
        debounce_ms: 150,
        trust_policy: TrustPolicy::Hardened,
    },
];

pub(crate) fn root_markers(language_id: &str) -> Vec<&'static str> {
    let family = match language_id {
        "javascript" | "javascriptreact" | "typescriptreact" => "typescript",
        "c" => "cpp",
        other => other,
    };
    if let Some(server) = BUILTINS.iter().find(|server| server.language_id == family) {
        return server.root_markers.to_vec();
    }
    let mut markers = Vec::new();
    for marker in BUILTINS.iter().flat_map(|server| server.root_markers) {
        if !markers.contains(marker) {
            markers.push(*marker);
        }
    }
    markers
}

pub(crate) fn query_driver(args: &[String]) -> bool {
    args.iter().any(|arg| {
        matches!(
            arg.split('=').next(),
            Some("--query-driver" | "-query-driver")
        )
    })
}

/// Ordered overrides and optional built-in discovery.
pub struct ServerCatalog {
    /// Overrides checked before built-in servers.
    pub overrides: Vec<ServerSpec>,
    /// Whether built-in servers may be resolved through PATH.
    pub allow_path_discovery: bool,
}

impl ServerCatalog {
    /// Find installed and explicitly configured commands, without starting servers.
    /// The root must be canonical so PATH lookup can exclude workspace executables.
    pub fn detect(&self, root: &Path) -> BTreeMap<String, ServerSpec> {
        BUILTINS
            .iter()
            .flat_map(|server| server.extensions.iter().copied())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .chain(
                self.overrides
                    .iter()
                    .flat_map(|s| s.extensions.iter().map(String::as_str)),
            )
            .filter_map(|ext| {
                let spec = self.resolve_extension(Some(root), ext)?;
                Some((ext.to_owned(), spec))
            })
            .collect()
    }

    /// Resolve a document with additional per-language overrides.
    pub fn resolve_with_overrides(
        &self,
        path: &Path,
        config_servers: &BTreeMap<String, LspServerOverride>,
    ) -> Option<ServerSpec> {
        self.resolve_with_overrides_for_root(None, path, config_servers)
    }

    pub(crate) fn resolve_with_overrides_for_root(
        &self,
        root: Option<&Path>,
        path: &Path,
        config_servers: &BTreeMap<String, LspServerOverride>,
    ) -> Option<ServerSpec> {
        if !config_servers.is_empty() {
            let ext = path.extension()?.to_str()?.to_ascii_lowercase();
            if let Some(mut spec) = specs_from_config(config_servers)
                .into_iter()
                .find(|spec| spec.extensions.contains(&ext))
            {
                spec.language_id = language(&ext).into();
                return spec.for_root(root);
            }
        }
        self.resolve_for_root(root, path)
    }

    /// Look up a document without workspace exclusion. Prefer `resolve_for_root` for launches.
    pub fn resolve(&self, path: &Path) -> Option<ServerSpec> {
        self.resolve_for_root(None, path)
    }

    /// Resolve a server with optional workspace exclusion, including overrides.
    pub fn resolve_for_root(&self, root: Option<&Path>, path: &Path) -> Option<ServerSpec> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        self.resolve_extension(root, &ext)
    }

    fn resolve_extension(&self, root: Option<&Path>, ext: &str) -> Option<ServerSpec> {
        if let Some(found) = self
            .overrides
            .iter()
            .find(|spec| spec.extensions.iter().any(|e| e == ext))
        {
            if !valid_command(&found.command, &found.args) {
                return None;
            }
            let mut spec = found.clone();
            if spec.language_id.is_empty() {
                spec.language_id = language(ext).into();
            }
            return spec.for_root(root);
        }
        if !self.allow_path_discovery {
            return None;
        }
        resolve_builtin(root, ext, &env::var_os("PATH")?)
    }
}

pub(crate) fn resolve_builtin(root: Option<&Path>, ext: &str, paths: &OsStr) -> Option<ServerSpec> {
    BUILTINS
        .iter()
        .filter(|server| server.extensions.contains(&ext))
        .find_map(|server| {
            let command = find_on_path(root, server.binary, paths)?
                .to_str()?
                .to_owned();
            Some(ServerSpec {
                id: server.id.into(),
                language_id: language(ext).into(),
                command,
                args: server.args.iter().map(|&s| s.into()).collect(),
                extensions: vec![ext.into()],
                debounce_ms: server.debounce_ms,
                initialization_options: None,
            })
        })
}
