//! Workspace boundaries and bounded reads of untrusted project files.
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

const CONFIG_LIMIT: usize = 256 * 1024;

pub(crate) fn is_trusted_root(root: &Path, trusted_roots: &[PathBuf]) -> bool {
    if trusted_roots.is_empty() {
        return false;
    }
    let Ok(real) = root.canonicalize() else {
        return false;
    };
    trusted_roots
        .iter()
        .any(|dir| dir.is_absolute() && dir.canonicalize().is_ok_and(|t| real.starts_with(t)))
}

/// Check the raw and resolved locations. Toolchain paths may have nonexistent
/// suffixes; still resolve their existing ancestors to catch symlink redirects.
pub(crate) fn outside(root: &Path, path: &Path) -> bool {
    let real_root = root.canonicalize().unwrap_or_else(|_| root.into());
    let inside = |p: &Path| p.starts_with(root) || p.starts_with(&real_root);
    let mut lexical = PathBuf::new();
    for component in path.components() {
        if component == Component::ParentDir {
            lexical.pop();
        } else {
            lexical.push(component);
        }
    }
    if inside(&lexical) {
        return false;
    }
    for parent in path.ancestors() {
        match parent.canonicalize() {
            Ok(real) => return !inside(&real),
            Err(err) if err.kind() == io::ErrorKind::NotFound && !parent.is_symlink() => (),
            _ => return false,
        }
    }
    false
}

pub(crate) fn read_bounded(path: &Path, limit: usize) -> io::Result<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if path.is_symlink() {
        return Err(io::Error::other("symlink"));
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err(io::Error::other("not a bounded regular file"));
    }
    let mut text = String::new();
    file.take(limit as u64 + 1).read_to_string(&mut text)?;
    if text.len() > limit {
        return Err(io::Error::other("file grew during read"));
    }
    Ok(text)
}

pub(crate) fn security_boundary(caller: &Path, workspace: &Path) -> PathBuf {
    if caller.starts_with(workspace) {
        workspace.into()
    } else {
        caller.into()
    }
}

fn absent(path: &Path) -> bool {
    path.symlink_metadata()
        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

pub(crate) fn rust_project_safe(root: &Path) -> bool {
    root.ancestors().all(|dir| {
        [
            "rust-toolchain",
            "rust-toolchain.toml",
            "rust-analyzer.toml",
            "rust-project.json",
        ]
        .iter()
        .all(|name| absent(&dir.join(name)))
    })
}

/// Cargo searches all the way to the filesystem root. Only exempt the user's
/// own Cargo directories; never follow an ancestor's .cargo symlink to qualify.
pub(crate) fn rust_cargo_config_safe(root: &Path, boundary: &Path) -> bool {
    let homes = [
        std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".cargo")),
        std::env::var_os("CARGO_HOME").map(PathBuf::from),
    ]
    .into_iter()
    .flatten()
    .filter(|p| p.is_absolute())
    .flat_map(|p| p.canonicalize().ok().into_iter().chain([p]))
    .collect::<Vec<_>>();
    root.ancestors().all(|dir| {
        let cargo = dir.join(".cargo");
        if homes.contains(&cargo) && outside(boundary, &cargo) {
            return true;
        }
        match cargo.symlink_metadata() {
            Err(e) => return e.kind() == io::ErrorKind::NotFound,
            Ok(meta) if !meta.is_dir() => return false,
            Ok(_) => (),
        }
        ["config.toml", "config"]
            .iter()
            .all(|name| absent(&cargo.join(name)))
    })
}

fn safe_python_path(dir: &Path, boundary: &Path, value: &str) -> bool {
    value.is_empty() || outside(boundary, &dir.join(value))
}

// Resolve each hop relative to its declaring file. Reject symlinked directory
// components too: O_NOFOLLOW in read_bounded protects only the final name.
fn extended_config(dir: &Path, boundary: &Path, value: &str) -> Option<PathBuf> {
    let target = dir.join(value);
    let mut path = boundary.to_path_buf();
    for part in target.strip_prefix(boundary).ok()?.components() {
        match part {
            Component::Normal(name) => {
                path.push(name);
                if path.symlink_metadata().ok()?.is_symlink() {
                    return None;
                }
            }
            Component::ParentDir if path != boundary => {
                path.pop();
            }
            Component::CurDir => (),
            _ => return None,
        }
    }
    (target.canonicalize().ok()? == path).then_some(path)
}

fn safe_extends(dir: &Path, boundary: &Path, value: &str, visited: &mut HashSet<PathBuf>) -> bool {
    if visited.len() >= 4 {
        return false;
    }
    let Some(path) = extended_config(dir, boundary, value) else {
        return false;
    };
    visited.insert(path.clone())
        && read_bounded(&path, CONFIG_LIMIT).is_ok_and(|text| {
            path.parent()
                .is_some_and(|parent| safe_json_config(parent, boundary, &text, visited))
        })
}

fn safe_json_config(
    dir: &Path,
    boundary: &Path,
    text: &str,
    visited: &mut HashSet<PathBuf>,
) -> bool {
    let Ok(Value::Object(config)) = serde_json::from_str(text) else {
        return false;
    };
    for key in ["pythonPath", "venvPath", "venv"] {
        if let Some(value) = config.get(key)
            && !value
                .as_str()
                .is_some_and(|s| safe_python_path(dir, boundary, s))
        {
            return false;
        }
    }
    config.get("extends").is_none_or(|value| {
        value
            .as_str()
            .is_some_and(|s| safe_extends(dir, boundary, s, visited))
    })
}

// Consume one scalar, leaving the delimiter intact even for quoted commas or
// hashes. Unsupported TOML in a Pyright inline table must not hide a setting.
fn pyright_value<'a>(root: &Path, boundary: &Path, key: &str, raw: &'a str) -> Option<&'a str> {
    let raw = raw.trim_start();
    let (value, rest) = if let Some(raw) = raw.strip_prefix('\'') {
        let (s, rest) = raw.split_once('\'')?;
        (Value::String(s.into()), rest)
    } else {
        let mut values = serde_json::Deserializer::from_str(raw).into_iter::<Value>();
        let value = values.next()?.ok()?;
        (value, &raw[values.byte_offset()..])
    };
    let safe = match key {
        "pythonPath" | "venvPath" | "venv" => safe_python_path(root, boundary, value.as_str()?),
        "extends" => safe_extends(root, boundary, value.as_str()?, &mut HashSet::new()),
        _ => matches!(value, Value::String(_) | Value::Bool(_) | Value::Number(_)),
    };
    safe.then(|| rest.trim_start())
}

fn end_of_setting(rest: &str) -> bool {
    rest.is_empty() || rest.starts_with('#')
}

fn safe_inline_pyright(root: &Path, boundary: &Path, value: &str) -> bool {
    let Some(mut entries) = value.strip_prefix('{').map(str::trim_start) else {
        return false;
    };
    if let Some(rest) = entries.strip_prefix('}') {
        return end_of_setting(rest.trim_start());
    }
    let mut seen = HashSet::new();
    loop {
        let Some((key, raw)) = entries.split_once('=') else {
            return false;
        };
        let key = key.trim();
        let key = key
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| key.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(key);
        if key.is_empty()
            || !key
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            || !seen.insert(key)
        {
            return false;
        }
        let Some(rest) = pyright_value(root, boundary, key, raw) else {
            return false;
        };
        if let Some(tail) = rest.strip_prefix('}') {
            return end_of_setting(tail.trim_start());
        }
        let Some(next) = rest.strip_prefix(',') else {
            return false;
        };
        entries = next.trim_start();
    }
}

fn safe_pyproject(root: &Path, boundary: &Path, text: &str) -> bool {
    // This scanner handles single-line settings only. Do not interpret text
    // inside multiline strings as headers or guess at escaped key names.
    if text.contains(['\\', '\u{feff}']) || text.contains("\"\"\"") || text.contains("'''") {
        return false;
    }
    let mut section = String::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line
                .split('#')
                .next()
                .unwrap_or_default()
                .replace([' ', '\t', '"', '\''], "");
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        let key = key.replace([' ', '\t', '"', '\''], "");
        let value = raw.trim();
        let path = match section.as_str() {
            "" => key,
            "[tool]" => format!("tool.{key}"),
            "[tool.pyright]" | "[tool.basedpyright]" => format!("tool.pyright.{key}"),
            _ => continue,
        };
        let safe = match path.as_str() {
            "tool" if value.starts_with('{') => {
                !value.contains("pyright")
                    && value.matches('{').count() == value.matches('}').count()
            }
            "tool.pyright" | "tool.basedpyright" => safe_inline_pyright(root, boundary, value),
            path if path.starts_with("tool.pyright.") || path.starts_with("tool.basedpyright.") => {
                match path.rsplit('.').next() {
                    Some(key @ ("pythonPath" | "venvPath" | "venv" | "extends")) => {
                        pyright_value(root, boundary, key, value).is_some_and(end_of_setting)
                    }
                    _ => true,
                }
            }
            _ => true,
        };
        if !safe {
            return false;
        }
    }
    true
}

pub(crate) fn pyright_safe(root: &Path) -> bool {
    pyright_safe_in(root, root)
}

pub(crate) fn pyright_safe_in(root: &Path, boundary: &Path) -> bool {
    if !absent(&root.join(".venv")) || !absent(&root.join("venv")) {
        return false;
    }
    for name in [
        "pyrightconfig.json",
        "basedpyrightconfig.json",
        "pyproject.toml",
    ] {
        let text = match read_bounded(&root.join(name), CONFIG_LIMIT) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return false,
        };
        if name.ends_with(".json") {
            if !safe_json_config(root, boundary, &text, &mut HashSet::new()) {
                return false;
            }
        } else if !safe_pyproject(root, boundary, &text) {
            return false;
        }
    }
    true
}

pub(crate) fn workspace_root(caller: &Path, file: &Path, language: &str) -> PathBuf {
    let boundary = caller
        .ancestors()
        .find(|dir| dir.join(".git").exists())
        .unwrap_or(caller);
    let js = matches!(
        language,
        "typescript" | "typescriptreact" | "javascript" | "javascriptreact"
    );
    let mut tsconfig = None;
    let markers: &[&str] = match language {
        "rust" => &["Cargo.toml"],
        "go" => &["go.mod"],
        _ if js => &["package.json"],
        "python" => &[
            "pyrightconfig.json",
            "basedpyrightconfig.json",
            "pyproject.toml",
        ],
        _ => &[
            "Cargo.toml",
            "tsconfig.json",
            "package.json",
            "go.work",
            "go.mod",
            "pyproject.toml",
            "pyrightconfig.json",
        ],
    };
    let mut nearest = None;
    for dir in file
        .ancestors()
        .skip(1)
        .take_while(|dir| dir.starts_with(boundary))
    {
        if language == "go" && dir.join("go.work").is_file() {
            return dir.into();
        }
        if js {
            if dir.join("pnpm-workspace.yaml").is_file() {
                return dir.into();
            }
            if dir.join("tsconfig.json").is_file() {
                tsconfig.get_or_insert(dir);
            }
        }
        if markers
            .iter()
            .any(|file| dir.join(file).symlink_metadata().is_ok())
        {
            nearest.get_or_insert(dir);
            if language == "rust" {
                if read_bounded(&dir.join("Cargo.toml"), CONFIG_LIMIT).is_ok_and(|s| {
                    s.lines().any(|line| {
                        let header = line.split('#').next().unwrap_or_default().trim();
                        header
                            .strip_prefix('[')
                            .and_then(|s| s.strip_suffix(']'))
                            .is_some_and(|table| {
                                table
                                    .split('.')
                                    .next()
                                    .is_some_and(|key| key.trim() == "workspace")
                            })
                    })
                }) {
                    return dir.into();
                }
            } else if language != "go" && !js {
                break;
            }
        }
    }
    tsconfig.or(nearest).unwrap_or(caller).into()
}
