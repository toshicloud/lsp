//! Best-effort source lookup for callers without a cursor position.
use std::path::Path;

use crate::pool::resolve_confined_path;
use crate::protocol::MAX_FRAME_BYTES;
use crate::trust::read_bounded;

pub(crate) fn ident(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '$')
}

/// LSP treats CRLF as a single break, and accepts CR or LF alone.
pub(crate) fn split_lines_lsp(content: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(content);
    std::iter::from_fn(move || {
        let line = rest.take()?;
        let Some(i) = line.find(['\r', '\n']) else {
            return Some(line);
        };
        let width = if line[i..].starts_with("\r\n") { 2 } else { 1 };
        rest = Some(&line[i + width..]);
        Some(&line[..i])
    })
}

/// Return the first exact identifier outside comments and quoted text.
/// The position is a zero-based line and UTF-16 character, not a byte offset.
pub fn resolve_symbol(root: &str, path: &str, name: &str) -> Option<(usize, usize)> {
    if name.is_empty() || !name.chars().all(ident) {
        return None;
    }
    let (_, file) = resolve_confined_path(root, path)?;
    let source = read_bounded(Path::new(&file), MAX_FRAME_BYTES).ok()?;
    let mut closing = None;
    for (number, line) in split_lines_lsp(&source).enumerate() {
        let mut rest = line;
        while !rest.is_empty() {
            if let Some(end) = closing {
                if let Some(next) = rest.strip_prefix(end) {
                    closing = None;
                    rest = next;
                } else {
                    if end != "*/" && rest.starts_with('\\') {
                        rest = &rest[1..];
                    }
                    rest = rest.get(rest.chars().next().map_or(0, char::len_utf8)..)?;
                }
                continue;
            }
            if rest.starts_with("//") || rest.starts_with('#') {
                break;
            }
            if let Some(next) = rest.strip_prefix("/*") {
                rest = next;
                closing = Some("*/");
                continue;
            }
            if let Some(quote) = ["\"\"\"", "'''", "\"", "'", "\x60"]
                .into_iter()
                .find(|q| rest.starts_with(q))
            {
                closing = Some(quote);
                rest = &rest[quote.len()..];
                continue;
            }
            let next = rest.trim_start_matches(ident);
            if next.len() == rest.len() {
                rest = &rest[rest.chars().next()?.len_utf8()..];
            } else {
                if &rest[..rest.len() - next.len()] == name {
                    let prefix = &line[..line.len() - rest.len()];
                    return Some((number, prefix.encode_utf16().count()));
                }
                rest = next;
            }
        }
    }
    None
}
