//! Configuration, query results and the interface to a language-server pool.
use std::collections::BTreeMap;
use std::time::Duration;

use crate::sanitize::{sanitize_collapsed_line, sanitize_single_line, sanitize_text};
use serde::Deserialize;

pub const DISABLED_REASON: &str =
    "LSP disabled; remove lsp.enabled=false or TOSHI_LSP=0 to use default-on LSP";

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct LspServerOverride {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct LspConfig {
    /// Only an omitted setting defers to the host's default.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_explicit_bool"
    )]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub servers: BTreeMap<String, LspServerOverride>,
}

fn deserialize_explicit_bool<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<bool>, D::Error> {
    bool::deserialize(de).map(Some)
}

/// Per-language server command and arguments.
pub type LspServerConfig = LspServerOverride;

impl LspConfig {
    /// Check a supplied configuration before using it for queries.
    pub fn validate(&self) -> Result<(), &'static str> {
        for (language, server) in &self.servers {
            let mut bytes = language.bytes();
            if !bytes.next().is_some_and(|b| b.is_ascii_lowercase())
                || !bytes.all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
                })
            {
                return Err("invalid server language id");
            }
            if server.command.trim().is_empty() || server.command.contains('\0') {
                return Err("server command cannot be blank or contain NUL");
            }
            if !std::path::Path::new(&server.command).is_absolute()
                && !crate::detect::bare_command(&server.command)
            {
                return Err("server command must be a bare name or absolute path");
            }
            if crate::detect::query_driver(&server.args) {
                return Err("server query drivers are disabled");
            }
            if server.args.iter().any(|arg| arg.contains('\0')) {
                return Err("server arguments must be free of NUL");
            }
        }
        Ok(())
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[repr(u8)]
pub enum DiagnosticSeverity {
    Error = 1,
    Warning = 2,
    Information = 3,
    Hint = 4,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DiagnosticTag {
    Unnecessary = 1,
    Deprecated = 2,
}

/// Both line and column are one-based.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct DiagnosticItem {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub severity: DiagnosticSeverity,
    pub code: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<DiagnosticTag>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum LspDiagnosticsState {
    Ready {
        provider: String,
        provider_epoch: u64,
        diagnostics: Vec<DiagnosticItem>,
    },
    Warming {
        server: String,
    },
    Unavailable {
        reason: String,
    },
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct LspCallEdge {
    pub caller_path: String,
    pub caller_line: usize,
    pub caller_symbol: Option<String>,
    pub callee_path: String,
    pub callee_line: usize,
    pub callee_symbol: String,
}

pub const MAX_LSP_QUERY_ITEMS: usize = 64;
pub const MAX_HOVER_CHARS: usize = 2048;
pub const MAX_SYMBOL_NAME_CHARS: usize = 256;

/// A workspace-confined location returned by a definition or references query.
/// Lines are 1-based; characters are 0-based UTF-16 code units.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct LspLocation {
    pub path: String,
    pub line: usize,
    pub character: usize,
    pub end_line: usize,
    pub end_character: usize,
    /// Sanitized source line, when available within the query budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

/// A sanitized symbol returned by `textDocument/documentSymbol` (hierarchical or flat).
/// Lines are 1-based; characters are 0-based UTF-16 code units.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct LspDocumentSymbol {
    pub name: String,
    pub kind: u32,
    pub detail: Option<String>,
    pub container_name: Option<String>,
    pub line: usize,
    pub character: usize,
    pub end_line: usize,
    pub end_character: usize,
}

/// A workspace symbol with a confined caller-relative file path.
/// Lines are 1-based; characters are 0-based UTF-16 code units.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct LspWorkspaceSymbol {
    pub path: String,
    pub name: String,
    pub kind: u32,
    pub detail: Option<String>,
    pub container_name: Option<String>,
    pub line: usize,
    pub character: usize,
    pub end_line: usize,
    pub end_character: usize,
}

pub fn sanitize_lsp_multiline(text: &str, max_chars: usize) -> String {
    let clean = sanitize_text(text);
    let text = clean.trim();
    if max_chars < 4 || text.chars().nth(max_chars).is_none() {
        return text.chars().take(max_chars).collect();
    }
    let prefix: String = text.chars().take(max_chars - 3).collect();
    format!("{}...", prefix.trim_end())
}

pub fn sanitize_lsp_single_line(text: &str, max_chars: usize) -> String {
    sanitize_collapsed_line(text, max_chars)
}

/// Whether a workspace-relative path contains no ANSI/control/bidi/newline characters that sanitization would alter.
pub fn is_safe_lsp_path(path: &str) -> bool {
    !path.is_empty() && sanitize_single_line(path) == path
}

pub trait LspBridge: Send + Sync {
    /// Existing injected bridges are opt-in. Hosts with a separate default override this.
    fn is_enabled(&self, config: &LspConfig) -> bool {
        config.enabled.unwrap_or(true)
    }

    /// Explicit semantic queries may warm a cold server. Input positions are zero-based UTF-16.
    fn goto_definition(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _config: &LspConfig,
    ) -> Vec<LspLocation> {
        Vec::new()
    }

    fn goto_type_definition(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _config: &LspConfig,
    ) -> Vec<LspLocation> {
        Vec::new()
    }

    fn goto_implementation(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _config: &LspConfig,
    ) -> Vec<LspLocation> {
        Vec::new()
    }

    fn outgoing_call_edges(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _config: &LspConfig,
    ) -> Vec<LspCallEdge> {
        Vec::new()
    }

    /// Search the workspace of the server selected by the anchor document.
    fn workspace_symbols(
        &self,
        _root: &str,
        _rel_path: &str,
        _query: &str,
        _max_results: usize,
        _config: &LspConfig,
    ) -> Vec<LspWorkspaceSymbol> {
        Vec::new()
    }

    #[allow(clippy::too_many_arguments)]
    fn find_references(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _include_declaration: bool,
        _max_results: usize,
        _config: &LspConfig,
    ) -> Vec<LspLocation> {
        Vec::new()
    }

    fn hover_info(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _config: &LspConfig,
    ) -> Option<String> {
        None
    }

    fn document_symbols(
        &self,
        _root: &str,
        _rel_path: &str,
        _max_results: usize,
        _config: &LspConfig,
    ) -> Vec<LspDocumentSymbol> {
        Vec::new()
    }

    /// Sync (path, full content) pairs to already-warm servers only.
    fn sync_warm_documents(&self, root: &str, files: &[(&str, &str)], timeout: Duration) -> usize;

    fn sync_warm_documents_with_config(
        &self,
        root: &str,
        files: &[(&str, &str)],
        timeout: Duration,
        _config: &LspConfig,
    ) -> usize {
        self.sync_warm_documents(root, files, timeout)
    }

    /// Never wait for startup. When requested, start warming a cold provider in the background.
    fn warm_diagnostics(
        &self,
        root: &str,
        file_path: &str,
        timeout: Duration,
        trigger_warm_on_cold: bool,
    ) -> LspDiagnosticsState;

    fn warm_diagnostics_with_config(
        &self,
        root: &str,
        file_path: &str,
        timeout: Duration,
        trigger_warm_on_cold: bool,
        _config: &LspConfig,
    ) -> LspDiagnosticsState {
        self.warm_diagnostics(root, file_path, timeout, trigger_warm_on_cold)
    }

    /// Warm only, zero-based position. Return within 500 ms; empty on timeout or unavailable.
    fn incoming_call_edges(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
    ) -> Vec<LspCallEdge>;

    /// Honor the remaining shared budget when the host supports bounded requests.
    fn incoming_call_edges_with_timeout(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        timeout: Duration,
    ) -> Vec<LspCallEdge> {
        let _ = timeout;
        self.incoming_call_edges(root, rel_path, line, character)
    }

    fn incoming_call_edges_with_config(
        &self,
        root: &str,
        rel_path: &str,
        line: usize,
        character: usize,
        timeout: Duration,
        _config: &LspConfig,
    ) -> Vec<LspCallEdge> {
        self.incoming_call_edges_with_timeout(root, rel_path, line, character, timeout)
    }
}
