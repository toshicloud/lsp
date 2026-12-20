//! Bounded LSP framing and local file URI conversion.
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::{
    DiagnosticItem, DiagnosticSeverity, DiagnosticTag, LspCallEdge, MAX_SYMBOL_NAME_CHARS,
    is_safe_lsp_path, sanitize_lsp_single_line,
};
use serde_json::Value;

/// Maximum JSON payload size in bytes.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Maximum header lines accepted per frame.
pub const MAX_HEADER_LINES: usize = 32;
const MAX_NOISE_LINES: usize = 64;
/// Maximum header line length in bytes.
pub const MAX_HEADER_LINE_BYTES: usize = 8192;

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid LSP frame")
}

/// Read one bounded LSP frame, returning `None` at EOF.
pub fn read_frame<R: BufRead>(reader: &mut R) -> io::Result<Option<Value>> {
    let mut length = None;
    let mut buf = Vec::new();
    let mut noise = 0;
    let mut headers = 0;
    loop {
        buf.clear();
        let size = reader
            .by_ref()
            .take(MAX_HEADER_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut buf)?;
        if size == 0 && headers == 0 && noise == 0 {
            return Ok(None);
        }
        if size > MAX_HEADER_LINE_BYTES || !buf.ends_with(b"\n") {
            return Err(invalid());
        }
        // Some servers print a banner before speaking LSP. Never resynchronize
        // inside a frame or skip a malformed Content-Length header.
        if length.is_none() && !is_header(&buf) {
            noise += 1;
            if noise > MAX_NOISE_LINES {
                return Err(invalid());
            }
            continue;
        }
        if !buf.is_ascii() {
            return Err(invalid());
        }
        let line = std::str::from_utf8(&buf)
            .map_err(|_| invalid())?
            .strip_suffix("\r\n")
            .ok_or_else(invalid)?;
        if line.is_empty() {
            let length = length.ok_or_else(invalid)?;
            let mut data = Vec::new();
            reader.by_ref().take(length as u64).read_to_end(&mut data)?;
            if data.len() != length {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            return serde_json::from_slice(&data)
                .map(Some)
                .map_err(|_| invalid());
        }
        headers += 1;
        if headers > MAX_HEADER_LINES {
            return Err(invalid());
        }
        let (key, value) = line.split_once(':').ok_or_else(invalid)?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(invalid());
        }
        if key.eq_ignore_ascii_case("Content-Length") {
            let value = value.trim();
            if length.is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            let n = value.parse::<usize>().map_err(|_| invalid())?;
            if !(1..=MAX_FRAME_BYTES).contains(&n) {
                return Err(invalid());
            }
            length = Some(n);
        }
    }
}

fn is_header(line: &[u8]) -> bool {
    let key = line.split(|&b| b == b':').next().unwrap_or_default();
    key.trim_ascii().eq_ignore_ascii_case(b"Content-Length")
        || (line.ends_with(b"\r\n")
            && key.len() < line.len()
            && !key.is_empty()
            && key.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-'))
}

pub(crate) fn frame_fits(value: &Value) -> bool {
    serde_json::to_vec(value).is_ok_and(|data| data.len() <= MAX_FRAME_BYTES)
}

/// Write a JSON value with LSP Content-Length framing.
pub fn write_frame<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    let data = serde_json::to_vec(value)?;
    if data.len() > MAX_FRAME_BYTES {
        return Err(invalid());
    }
    write!(writer, "Content-Length: {}\r\n\r\n", data.len())?;
    writer.write_all(&data)?;
    writer.flush()
}

/// Percent-encode a local path as a file URI.
pub fn path_to_file_uri(path: &Path) -> String {
    let mut uri = String::from("file://");
    for &byte in path.as_os_str().as_encoded_bytes() {
        match byte {
            b'/' | b'-' | b'.' | b'_' | b'~' | b'@' | b'+' | b'=' | b',' | b':' | b'(' | b')' => {
                uri.push(char::from(byte))
            }
            _ if byte.is_ascii_alphanumeric() => uri.push(char::from(byte)),
            _ => {
                let _ = write!(uri, "%{byte:02X}");
            }
        }
    }
    uri
}

/// Decode a local file URI, rejecting invalid paths.
pub fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let path = rest.strip_prefix("localhost").unwrap_or(rest);
    if !path.starts_with('/') || path.contains(['?', '#']) {
        return None;
    }
    let mut bytes = path.bytes();
    let mut out = Vec::new();
    while let Some(mut byte) = bytes.next() {
        if byte == b'%' {
            let mut digit = || char::from(bytes.next()?).to_digit(16);
            byte = (digit()? * 16 + digit()?) as u8;
        }
        if byte == 0 {
            return None;
        }
        out.push(byte);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(std::ffi::OsString::from_vec(out).into())
    }
    #[cfg(not(unix))]
    Some(String::from_utf8(out).ok()?.into())
}

fn one_based(number: &Value) -> Option<usize> {
    usize::try_from(number.as_u64()?).ok()?.checked_add(1)
}

pub(crate) fn diagnostics(path: &str, values: &Value) -> Option<Vec<DiagnosticItem>> {
    if !is_safe_lsp_path(path) {
        return None;
    }
    values
        .as_array()?
        .iter()
        .map(|v| {
            let start = &v["range"]["start"];
            let severity = match &v["severity"] {
                Value::Null => DiagnosticSeverity::Error,
                n if n == 1 => DiagnosticSeverity::Error,
                n if n == 2 => DiagnosticSeverity::Warning,
                n if n == 3 => DiagnosticSeverity::Information,
                n if n == 4 => DiagnosticSeverity::Hint,
                _ => return None,
            };
            let code = match &v["code"] {
                Value::String(s) => Some(sanitize_lsp_single_line(s, 64)),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            };
            Some(DiagnosticItem {
                path: path.into(),
                line: one_based(&start["line"])?,
                column: one_based(&start["character"])?,
                severity,
                code,
                tags: v["tags"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|tag| match tag.as_u64()? {
                        1 => Some(DiagnosticTag::Unnecessary),
                        2 => Some(DiagnosticTag::Deprecated),
                        _ => None,
                    })
                    .collect(),
                message: sanitize_lsp_single_line(v["message"].as_str()?, 512),
            })
        })
        .collect()
}

pub(crate) fn confined_item(root: &Path, item: &Value) -> Option<String> {
    confined_uri(root, item["uri"].as_str()?)
}

pub(crate) fn confined_uri(root: &Path, uri: &str) -> Option<String> {
    let path = file_uri_to_path(uri)?;
    let real = path.canonicalize().ok()?;
    if !real.is_file() {
        return None;
    }
    Some(real.strip_prefix(root).ok()?.to_str()?.to_owned())
}

pub(crate) fn call_edge(
    root: &Path,
    item: &Value,
    callee: &str,
    call: &Value,
) -> Option<LspCallEdge> {
    let from = &call["from"];
    let caller_path = confined_item(root, from)?;
    edge(from, caller_path, item, callee, call)
}

pub(crate) fn outgoing_edge(
    root: &Path,
    item: &Value,
    caller: &str,
    call: &Value,
) -> Option<LspCallEdge> {
    let to = &call["to"];
    edge(item, caller.to_owned(), to, &confined_item(root, to)?, call)
}

fn edge(
    from: &Value,
    caller_path: String,
    item: &Value,
    callee: &str,
    call: &Value,
) -> Option<LspCallEdge> {
    if !is_safe_lsp_path(&caller_path) || !is_safe_lsp_path(callee) {
        return None;
    }
    let symbol = |name: &str| sanitize_lsp_single_line(name, MAX_SYMBOL_NAME_CHARS);
    let line =
        |v: &Value| one_based(&v.get("selectionRange").unwrap_or(&v["range"])["start"]["line"]);
    Some(LspCallEdge {
        caller_path,
        caller_line: call["fromRanges"]
            .get(0)
            .and_then(|r| one_based(&r["start"]["line"]))
            .or_else(|| line(from))?,
        caller_symbol: from["name"].as_str().map(symbol),
        callee_path: callee.into(),
        callee_line: line(item)?,
        callee_symbol: symbol(item["name"].as_str()?),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum DocKey {
    Path(PathBuf),
    Raw(String),
}

impl DocKey {
    pub(crate) fn from_uri(uri: &str) -> Self {
        file_uri_to_path(uri).map_or_else(|| Self::Raw(uri.into()), Self::Path)
    }
}

struct Publication {
    published_version: Option<u64>,
    seq: u64,
    at: Instant,
    items: Value,
}

#[derive(Default)]
struct Inbox {
    publish_seq: u64,
    // Only keep publications for documents opened on this connection.
    notified: HashMap<DocKey, Option<Publication>>,
    closed: bool,
}

#[derive(Default)]
pub(crate) struct PushDiagnostics {
    inbox: Mutex<Inbox>,
    changed: Condvar,
}

impl PushDiagnostics {
    pub(crate) fn watch(&self, uri: &str) -> u64 {
        let mut inbox = self.inbox.lock().unwrap_or_else(PoisonError::into_inner);
        inbox.notified.entry(DocKey::from_uri(uri)).or_default();
        inbox.publish_seq
    }

    pub(crate) fn sequence(&self) -> u64 {
        self.inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .publish_seq
    }

    pub(crate) fn unwatch(&self, key: &DocKey) {
        self.inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .notified
            .remove(key);
        self.changed.notify_all();
    }

    pub(crate) fn publish(&self, mut params: Value) {
        let Some(uri) = params["uri"].as_str() else {
            return;
        };
        let mut inbox = self.inbox.lock().unwrap_or_else(PoisonError::into_inner);
        inbox.publish_seq += 1;
        let seq = inbox.publish_seq;
        let Some(slot) = inbox.notified.get_mut(&DocKey::from_uri(uri)) else {
            return;
        };
        let published_version = params["version"].as_u64();
        if !params["version"].is_null() && published_version.is_none() {
            return;
        }
        if let (Some(old), Some(new)) = (
            slot.as_ref().and_then(|p| p.published_version),
            published_version,
        ) && old > new
        {
            return;
        }
        *slot = Some(Publication {
            published_version,
            seq,
            at: Instant::now(),
            items: params["diagnostics"].take(),
        });
        self.changed.notify_all();
    }

    pub(crate) fn close(&self) {
        self.inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed = true;
        self.changed.notify_all();
    }

    pub(crate) fn wait(
        &self,
        uri: &str,
        version: u64,
        before: u64,
        settle: Duration,
        timeout: Duration,
    ) -> Option<Value> {
        let start = Instant::now();
        let key = DocKey::from_uri(uri);
        let mut inbox = self.inbox.lock().ok()?;
        while !inbox.closed {
            let mut wait = timeout.saturating_sub(start.elapsed());
            if let Some(p) = inbox.notified.get(&key)?.as_ref()
                && p.seq > before
                && p.published_version.is_none_or(|v| v == version)
            {
                let quiet = settle.saturating_sub(p.at.elapsed());
                if quiet.is_zero() {
                    return Some(p.items.clone());
                }
                wait = wait.min(quiet);
            }
            if wait.is_zero() {
                return None;
            }
            inbox = self.changed.wait_timeout(inbox, wait).ok()?.0;
        }
        None
    }
}
