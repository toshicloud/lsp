//! Translate between the public UTF-16 API and negotiated wire positions.
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::LspClient;
use crate::protocol::{MAX_FRAME_BYTES, confined_uri};
use crate::source::split_lines_lsp;
use crate::trust::read_bounded;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
/// Units used for character offsets on the wire.
pub enum PositionEncoding {
    /// UTF-8 bytes.
    Utf8,
    #[default]
    /// UTF-16 code units.
    Utf16,
    /// Unicode scalar values.
    Utf32,
}

impl PositionEncoding {
    pub(super) fn parse(value: Option<&str>) -> Self {
        match value {
            Some("utf-8") => Self::Utf8,
            Some("utf-32") => Self::Utf32,
            _ => Self::Utf16,
        }
    }

    fn width(self, ch: char) -> usize {
        match self {
            Self::Utf8 => ch.len_utf8(),
            Self::Utf16 => ch.len_utf16(),
            Self::Utf32 => 1,
        }
    }

    /// Convert a zero-based column on a single line, rejecting split code points.
    pub fn convert(self, line: &str, column: usize, target: Self) -> Option<usize> {
        let (mut from, mut to) = (0, 0);
        for ch in line.chars() {
            if from >= column {
                break;
            }
            from += self.width(ch);
            to += target.width(ch);
        }
        (from == column).then_some(to)
    }

    pub(super) fn to_utf16(self, text: &str, line: usize, column: usize) -> Option<usize> {
        self.convert(split_lines_lsp(text).nth(line)?, column, Self::Utf16)
    }
}

impl LspClient {
    /// Return the encoding negotiated during initialization.
    pub fn position_encoding(&self) -> PositionEncoding {
        self.encoding
    }

    pub(super) fn position_text(&self, uri: &str) -> Option<Arc<str>> {
        self.open_text(uri).or_else(|| {
            let path = self.root.join(confined_uri(&self.root, uri)?);
            read_bounded(&path, MAX_FRAME_BYTES).ok().map(Into::into)
        })
    }

    pub(super) fn encode_position(&self, params: &mut Value) -> Option<()> {
        if self.encoding == PositionEncoding::Utf16 || !params["position"].is_object() {
            return Some(());
        }
        let text = self.position_text(params["textDocument"]["uri"].as_str()?)?;
        let pos = &mut params["position"];
        let line = split_lines_lsp(&text).nth(usize::try_from(pos["line"].as_u64()?).ok()?)?;
        let column = usize::try_from(pos["character"].as_u64()?).ok()?;
        pos["character"] = PositionEncoding::Utf16
            .convert(line, column, self.encoding)?
            .into();
        Some(())
    }

    // Only decode public location/symbol results. Opaque hierarchy items must
    // be sent back to the server with their original wire ranges intact.
    pub(super) fn decode_ranges(
        &self,
        method: &str,
        uri: Option<&str>,
        result: &mut Value,
        start: Instant,
        timeout: Duration,
    ) -> Option<()> {
        if self.encoding == PositionEncoding::Utf16
            || !matches!(
                method,
                "textDocument/definition"
                    | "textDocument/typeDefinition"
                    | "textDocument/implementation"
                    | "workspace/symbol"
                    | "textDocument/references"
                    | "textDocument/documentSymbol"
            )
        {
            return Some(());
        }
        let mut last: Option<(String, Arc<str>)> = None;
        let mut pending = vec![result];
        while let Some(item) = pending.pop() {
            if start.elapsed() >= timeout {
                return None;
            }
            if let Value::Array(items) = item {
                pending.extend(items.iter_mut().rev());
                continue;
            }
            if !item.is_object() {
                continue;
            }
            if item["location"].is_object() {
                pending.push(&mut item["location"]);
                continue;
            }
            let Some(target) = item["targetUri"]
                .as_str()
                .or_else(|| item["uri"].as_str())
                .or(uri)
            else {
                continue;
            };
            if last.as_ref().is_none_or(|(name, _)| name != target) {
                let Some(text) = self.position_text(target) else {
                    *item = Value::Null;
                    continue;
                };
                last = Some((target.to_owned(), text));
            }
            let (_, text) = last.as_ref()?;
            for field in [
                "range",
                "selectionRange",
                "targetRange",
                "targetSelectionRange",
            ] {
                let Some(range) = item.get_mut(field) else {
                    continue;
                };
                for end in ["start", "end"] {
                    let Some(pos) = range.get_mut(end) else {
                        continue;
                    };
                    let line = usize::try_from(pos["line"].as_u64()?).ok()?;
                    let column = usize::try_from(pos["character"].as_u64()?).ok()?;
                    pos["character"] = self.encoding.to_utf16(text, line, column)?.into();
                }
            }
            if let Some(children) = item.get_mut("children") {
                pending.push(children);
            }
        }
        Some(())
    }
}
