//! Bounded, capability-gated semantic queries. Server paths are relative to the caller's
//! canonical root, which may be narrower than the language server's workspace.
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path};
use std::time::{Duration, Instant};

use crate::{
    LspCallEdge, LspDocumentSymbol, LspLocation, LspWorkspaceSymbol, MAX_HOVER_CHARS,
    MAX_LSP_QUERY_ITEMS, MAX_SYMBOL_NAME_CHARS, is_safe_lsp_path, sanitize_lsp_multiline,
    sanitize_lsp_single_line,
};
use serde_json::{Value, json};

use super::client::LspClient;
use super::protocol::{MAX_FRAME_BYTES, confined_uri};
use super::trust::read_bounded;
use crate::source::{ident, split_lines_lsp};

pub(super) const SEMANTIC_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_SYMBOL_DEPTH: usize = 32;

impl LspClient {
    pub fn goto_definition(
        &self,
        canon_root: &Path,
        uri: &str,
        line: usize,
        character: usize,
        timeout: Duration,
    ) -> Vec<LspLocation> {
        if !self.definition || timeout.is_zero() {
            return Vec::new();
        }
        self.locations(
            canon_root,
            "textDocument/definition",
            position_params(uri, line, character),
            MAX_LSP_QUERY_ITEMS,
            timeout,
        )
    }

    pub fn goto_type_definition(
        &self,
        canon_root: &Path,
        uri: &str,
        line: usize,
        character: usize,
        timeout: Duration,
    ) -> Vec<LspLocation> {
        if !self.type_definition || timeout.is_zero() {
            return Vec::new();
        }
        self.locations(
            canon_root,
            "textDocument/typeDefinition",
            position_params(uri, line, character),
            MAX_LSP_QUERY_ITEMS,
            timeout,
        )
    }

    pub fn goto_implementation(
        &self,
        canon_root: &Path,
        uri: &str,
        line: usize,
        character: usize,
        timeout: Duration,
    ) -> Vec<LspLocation> {
        if !self.implementation || timeout.is_zero() {
            return Vec::new();
        }
        self.locations(
            canon_root,
            "textDocument/implementation",
            position_params(uri, line, character),
            MAX_LSP_QUERY_ITEMS,
            timeout,
        )
    }

    pub fn workspace_symbols(
        &self,
        root: &Path,
        query: &str,
        max_results: usize,
        timeout: Duration,
    ) -> Vec<LspWorkspaceSymbol> {
        let cap = max_results.min(MAX_LSP_QUERY_ITEMS);
        if !self.workspace_symbol || cap == 0 || timeout.is_zero() {
            return Vec::new();
        }
        let start = Instant::now();
        let Some(Value::Array(items)) =
            self.request("workspace/symbol", json!({"query":query}), timeout)
        else {
            return Vec::new();
        };
        items
            .iter()
            .take_while(|_| start.elapsed() < timeout)
            .filter_map(|item| {
                let path = semantic_path(root, item["location"]["uri"].as_str()?)?;
                let s = symbol(item, None)?;
                Some(LspWorkspaceSymbol {
                    path,
                    name: s.name,
                    kind: s.kind,
                    detail: s.detail,
                    container_name: s.container_name,
                    line: s.line,
                    character: s.character,
                    end_line: s.end_line,
                    end_character: s.end_character,
                })
            })
            .take(cap)
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn find_references(
        &self,
        canon_root: &Path,
        uri: &str,
        line: usize,
        character: usize,
        include_declaration: bool,
        max_results: usize,
        timeout: Duration,
    ) -> Vec<LspLocation> {
        let cap = max_results.min(MAX_LSP_QUERY_ITEMS);
        if !self.references || cap == 0 || timeout.is_zero() {
            return Vec::new();
        }
        let mut params = position_params(uri, line, character);
        params["context"] = json!({"includeDeclaration": include_declaration});
        self.locations(canon_root, "textDocument/references", params, cap, timeout)
    }

    fn locations(
        &self,
        root: &Path,
        method: &str,
        params: Value,
        cap: usize,
        timeout: Duration,
    ) -> Vec<LspLocation> {
        let start = Instant::now();
        let Some(result) = self.request(method, params, timeout) else {
            return Vec::new();
        };
        let items = match &result {
            Value::Array(items) => items.as_slice(),
            item => std::slice::from_ref(item),
        };
        let mut seen = HashSet::new();
        let mut locations: Vec<_> = items
            .iter()
            .take_while(|_| start.elapsed() < timeout)
            .filter_map(|item| location(root, item))
            .filter(|loc| seen.insert(loc.clone()))
            .take(cap)
            .collect();
        // Group by path only after deduplication and limiting. Read each file
        // once, keeping at most one source file in memory at a time.
        let mut by_path = HashMap::<_, Vec<_>>::new();
        for loc in &mut locations {
            by_path
                .entry(&loc.path)
                .or_default()
                .push((loc.line, &mut loc.snippet));
        }
        for (path, mut targets) in by_path {
            if start.elapsed() >= timeout {
                break;
            }
            let Ok(text) = read_bounded(&root.join(path), MAX_FRAME_BYTES) else {
                continue;
            };
            targets.sort_unstable_by_key(|(line, _)| *line);
            let mut lines = split_lines_lsp(&text).enumerate().peekable();
            for (target, snippet) in targets {
                if start.elapsed() >= timeout {
                    break;
                }
                while lines.next_if(|(i, _)| *i + 1 < target).is_some() {}
                if let Some((_, line)) = lines.peek() {
                    *snippet = Some(sanitize_lsp_single_line(line, 512));
                }
            }
        }
        locations
    }

    pub fn hover_info(
        &self,
        uri: &str,
        line: usize,
        character: usize,
        timeout: Duration,
    ) -> Option<String> {
        if !self.hover || timeout.is_zero() {
            return None;
        }
        let result = self.request(
            "textDocument/hover",
            position_params(uri, line, character),
            timeout,
        )?;
        let raw = match &result["contents"] {
            Value::Array(items) => items
                .iter()
                .filter_map(hover_part)
                .collect::<Vec<_>>()
                .join("\n\n"),
            part => hover_part(part)?,
        };
        let text = sanitize_lsp_multiline(&raw, MAX_HOVER_CHARS);
        (!text.is_empty()).then_some(text)
    }

    pub fn document_symbols(
        &self,
        canon_root: &Path,
        uri: &str,
        max_results: usize,
        timeout: Duration,
    ) -> Vec<LspDocumentSymbol> {
        let cap = max_results.min(MAX_LSP_QUERY_ITEMS);
        if !self.document_symbol || cap == 0 || timeout.is_zero() {
            return Vec::new();
        }
        let params = json!({"textDocument": {"uri": uri}});
        let mut out = Vec::new();
        if let Some(Value::Array(items)) =
            self.request("textDocument/documentSymbol", params, timeout)
        {
            symbols(canon_root, &items, None, 0, cap, &mut out);
        }
        out
    }

    pub(super) fn incoming_call_edges_via_references(
        &self,
        canon_root: &Path,
        uri: &str,
        line: usize,
        character: usize,
        callee_symbol: String,
        remaining: Duration,
    ) -> Vec<LspCallEdge> {
        let start = Instant::now();
        let Some(callee_path) = semantic_path(canon_root, uri) else {
            return Vec::new();
        };
        let Some(callee_line) = line.checked_add(1) else {
            return Vec::new();
        };
        let references = self.find_references(
            canon_root,
            uri,
            line,
            character,
            false,
            MAX_LSP_QUERY_ITEMS,
            remaining.saturating_sub(start.elapsed()),
        );
        let mut files: HashMap<&str, Option<String>> = HashMap::new();
        references
            .iter()
            .take_while(|_| start.elapsed() < remaining)
            .filter(|loc| loc.path != callee_path || loc.line != callee_line)
            .filter(|loc| {
                files
                    .entry(&loc.path)
                    .or_insert_with(|| {
                        read_bounded(&canon_root.join(&loc.path), MAX_FRAME_BYTES).ok()
                    })
                    .as_deref()
                    .is_some_and(|content| is_call_site(content, loc))
            })
            .map(|loc| LspCallEdge {
                caller_path: loc.path.clone(),
                caller_line: loc.line,
                caller_symbol: None,
                callee_path: callee_path.clone(),
                callee_line,
                callee_symbol: callee_symbol.clone(),
            })
            .collect()
    }
}

// A reference can also be an import, type annotation or value. Only promote it to a
// call when the source has an argument list directly after this single-line range.
fn is_call_site(content: &str, loc: &LspLocation) -> bool {
    if loc.end_line != loc.line || loc.end_character <= loc.character {
        return false;
    }
    let Some(line) = split_lines_lsp(content).nth(loc.line.saturating_sub(1)) else {
        return false;
    };
    let Some(end) = utf16_offset(line, loc.end_character) else {
        return false;
    };
    if utf16_offset(line, loc.character).is_none() {
        return false;
    }
    let suffix = line[end..].trim_start_matches([' ', '\t']);
    if suffix.starts_with('(') {
        return true;
    }
    // Allow f<T>(...) and f::<Vec<T>>(...), but don't scan an unbounded line
    // or skip a second argument list if the first one isn't followed by '('.
    const MAX_GENERIC_BYTES: usize = 1024;
    let Some(args) = suffix
        .strip_prefix("::")
        .unwrap_or(suffix)
        .strip_prefix('<')
    else {
        return false;
    };
    let mut depth = 1;
    for (i, byte) in args.bytes().take(MAX_GENERIC_BYTES).enumerate() {
        match byte {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return args[i + 1..]
                        .trim_start_matches([' ', '\t'])
                        .starts_with('(');
                }
            }
            b'\r' | b'\n' => return false,
            _ => {}
        }
    }
    false
}

fn position_params(uri: &str, line: usize, character: usize) -> Value {
    json!({"textDocument":{"uri": uri}, "position":{"line": line, "character": character}})
}

fn position(value: &Value) -> Option<(usize, usize)> {
    let line = usize::try_from(value["line"].as_u64()?)
        .ok()?
        .checked_add(1)?;
    let character = usize::try_from(value["character"].as_u64()?).ok()?;
    Some((line, character))
}

fn semantic_path(root: &Path, uri: &str) -> Option<String> {
    let path = confined_uri(root, uri)?;
    // Paths identify files: never sanitize one into a different filename.
    (is_safe_lsp_path(&path)
        && Path::new(&path)
            .components()
            .all(|c| matches!(c, Component::Normal(_))))
    .then_some(path)
}

fn location(root: &Path, item: &Value) -> Option<LspLocation> {
    let (uri, range) = if let Some(uri) = item.get("targetUri") {
        (
            uri,
            item.get("targetSelectionRange")
                .filter(|r| r.is_object())
                .unwrap_or(&item["targetRange"]),
        )
    } else {
        (&item["uri"], &item["range"])
    };
    let (line, character) = position(&range["start"])?;
    let (end_line, end_character) = position(&range["end"])?;
    Some(LspLocation {
        path: semantic_path(root, uri.as_str()?)?,
        line,
        character,
        end_line,
        end_character,
        snippet: None,
    })
}

fn hover_part(part: &Value) -> Option<String> {
    let value = part.as_str().or_else(|| part["value"].as_str())?;
    if value.trim().is_empty() {
        return None;
    }
    if let Some(lang) = label(&part["language"]) {
        Some(format!("```{lang}\n{value}\n```"))
    } else {
        Some(value.to_owned())
    }
}

fn label(value: &Value) -> Option<String> {
    let text = sanitize_lsp_single_line(value.as_str()?, MAX_SYMBOL_NAME_CHARS);
    (!text.is_empty()).then_some(text)
}

fn symbol(item: &Value, parent: Option<&str>) -> Option<LspDocumentSymbol> {
    let (range, selection, container_name) = if let Some(loc) = item.get("location") {
        (&loc["range"], None, label(&item["containerName"]))
    } else {
        (
            &item["range"],
            position(&item["selectionRange"]["start"]),
            parent.map(str::to_owned),
        )
    };
    let (line, character) = selection.or_else(|| position(&range["start"]))?;
    let (end_line, end_character) = position(&range["end"])?;
    Some(LspDocumentSymbol {
        name: label(&item["name"])?,
        kind: u32::try_from(item["kind"].as_u64()?).ok()?,
        detail: label(&item["detail"]),
        container_name,
        line,
        character,
        end_line,
        end_character,
    })
}

fn symbols(
    root: &Path,
    items: &[Value],
    parent: Option<&str>,
    depth: usize,
    cap: usize,
    out: &mut Vec<LspDocumentSymbol>,
) {
    if depth >= MAX_SYMBOL_DEPTH {
        return;
    }
    for item in items {
        if out.len() >= cap {
            break;
        }
        if let Some(loc) = item.get("location")
            && loc["uri"]
                .as_str()
                .and_then(|uri| semantic_path(root, uri))
                .is_none()
        {
            continue;
        }
        let Some(symbol) = symbol(item, parent) else {
            continue;
        };
        let name = symbol.name.clone();
        out.push(symbol);
        if item.get("location").is_none()
            && let Some(children) = item["children"].as_array()
        {
            symbols(root, children, Some(&name), depth + 1, cap, out);
        }
    }
}

fn utf16_offset(line: &str, mut character: usize) -> Option<usize> {
    for (offset, ch) in line.char_indices() {
        if character == 0 {
            return Some(offset);
        }
        character = character.checked_sub(ch.len_utf16())?;
    }
    (character == 0).then_some(line.len())
}

pub(super) fn identifier(content: &str, line: usize, character: usize) -> Option<String> {
    let line = split_lines_lsp(content).nth(line)?;
    let offset = utf16_offset(line, character)?;
    let left = line[..offset].trim_end_matches(ident).len();
    let right = line.len() - line[offset..].trim_start_matches(ident).len();
    (right > offset).then(|| sanitize_lsp_single_line(&line[left..right], MAX_SYMBOL_NAME_CHARS))
}
