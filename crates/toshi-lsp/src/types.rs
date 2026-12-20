//! Configuration, query results and the interface to a language-server pool.
use std::collections::BTreeMap;
use std::time::Duration;

use crate::sanitize::{sanitize_collapsed_line, sanitize_single_line, sanitize_text};
use serde::Deserialize;

/// Reason returned when queries are disabled.
pub const DISABLED_REASON: &str =
    "LSP disabled; remove lsp.enabled=false or TOSHI_LSP=0 to use default-on LSP";

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
/// Command selected for a language in the caller configuration.
pub struct LspServerOverride {
    /// Executable name or absolute path.
    pub command: String,
    #[serde(default)]
    /// Arguments passed without a shell.
    pub args: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
/// Serializable per-query settings. Unknown keys are rejected.
pub struct LspConfig {
    /// Only an omitted setting defers to the host's default.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_explicit_bool"
    )]
    pub enabled: Option<bool>,
    #[serde(default)]
    /// Overrides keyed by language ID.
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
    pub fn validate(&self) -> Result<(), LspError> {
        for (language, server) in &self.servers {
            let mut bytes = language.bytes();
            if !bytes.next().is_some_and(|b| b.is_ascii_lowercase())
                || !bytes.all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
                })
            {
                return Err(LspError::invalid("invalid server language id"));
            }
            if server.command.trim().is_empty() || server.command.contains('\0') {
                return Err(LspError::invalid(
                    "server command cannot be blank or contain NUL",
                ));
            }
            if !std::path::Path::new(&server.command).is_absolute()
                && !crate::detect::bare_command(&server.command)
            {
                return Err(LspError::invalid(
                    "server command must be a bare name or absolute path",
                ));
            }
            if crate::detect::query_driver(&server.args) {
                return Err(LspError::invalid("server query drivers are disabled"));
            }
            if server.args.iter().any(|arg| arg.contains('\0')) {
                return Err(LspError::invalid("server arguments must be free of NUL"));
            }
        }
        Ok(())
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[repr(u8)]
#[non_exhaustive]
/// Severity in protocol order.
pub enum DiagnosticSeverity {
    /// Error.
    Error = 1,
    /// Warning.
    Warning = 2,
    /// Informational message.
    Information = 3,
    /// Hint.
    Hint = 4,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
/// Additional diagnostic classification.
pub enum DiagnosticTag {
    /// Unnecessary code.
    Unnecessary = 1,
    /// Deprecated code.
    Deprecated = 2,
}

/// Both line and column are one-based.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DiagnosticItem {
    /// Path relative to the caller workspace.
    pub path: String,
    /// One-based start line.
    pub line: usize,
    /// One-based start column.
    pub column: usize,
    /// Reported severity.
    pub severity: DiagnosticSeverity,
    /// Optional diagnostic identifier.
    pub code: Option<String>,
    /// Diagnostic message from the server; sanitize before displaying.
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    /// Recognized diagnostic tags.
    pub tags: Vec<DiagnosticTag>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
/// Outcome of a diagnostics request.
pub enum LspDiagnosticsState {
    /// A completed diagnostic report.
    Ready {
        /// Server ID.
        provider: String,
        /// Generation of this provider in the pool.
        provider_epoch: u64,
        /// Diagnostics, empty for a clean report.
        diagnostics: Vec<DiagnosticItem>,
    },
    /// Provider initialization is in progress.
    Warming {
        /// Server ID.
        server: String,
    },
    /// No trustworthy report is available.
    Unavailable {
        /// Explanation for the caller.
        reason: String,
    },
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
/// A call from one workspace location to another.
pub struct LspCallEdge {
    /// Caller file.
    pub caller_path: String,
    /// One-based call site line.
    pub caller_line: usize,
    /// Calling symbol, if known.
    pub caller_symbol: Option<String>,
    /// Called file.
    pub callee_path: String,
    /// One-based definition line.
    pub callee_line: usize,
    /// Called symbol name.
    pub callee_symbol: String,
}

/// Hard limit for semantic result lists.
pub const MAX_LSP_QUERY_ITEMS: usize = 64;
/// Maximum sanitized hover length.
pub const MAX_HOVER_CHARS: usize = 2048;
/// Maximum sanitized symbol name length.
pub const MAX_SYMBOL_NAME_CHARS: usize = 256;

/// A workspace-confined location returned by a definition or references query.
/// Lines are 1-based; characters are 0-based UTF-16 code units.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LspLocation {
    /// Path relative to the caller workspace.
    pub path: String,
    /// One-based start line.
    pub line: usize,
    /// Zero-based UTF-16 start column.
    pub character: usize,
    /// One-based end line.
    pub end_line: usize,
    /// Exclusive zero-based UTF-16 end column.
    pub end_character: usize,
    /// Sanitized source line, when available within the query budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

/// A sanitized symbol returned by `textDocument/documentSymbol` (hierarchical or flat).
/// Lines are 1-based; characters are 0-based UTF-16 code units.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LspDocumentSymbol {
    /// Sanitized symbol name.
    pub name: String,
    /// Numeric LSP SymbolKind.
    pub kind: u32,
    /// Optional symbol detail.
    pub detail: Option<String>,
    /// Enclosing symbol, if known.
    pub container_name: Option<String>,
    /// One-based start line.
    pub line: usize,
    /// Zero-based UTF-16 start column.
    pub character: usize,
    /// One-based end line.
    pub end_line: usize,
    /// Exclusive zero-based UTF-16 end column.
    pub end_character: usize,
}

/// A workspace symbol with a confined caller-relative file path.
/// Lines are 1-based; characters are 0-based UTF-16 code units.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LspWorkspaceSymbol {
    /// Path relative to the caller workspace.
    pub path: String,
    /// Sanitized symbol name.
    pub name: String,
    /// Numeric LSP SymbolKind.
    pub kind: u32,
    /// Optional symbol detail.
    pub detail: Option<String>,
    /// Enclosing symbol, if known.
    pub container_name: Option<String>,
    /// One-based start line.
    pub line: usize,
    /// Zero-based UTF-16 start column.
    pub character: usize,
    /// One-based end line.
    pub end_line: usize,
    /// Exclusive zero-based UTF-16 end column.
    pub end_character: usize,
}

/// Clean and truncate multiline output to a character budget.
pub fn sanitize_lsp_multiline(text: &str, max_chars: usize) -> String {
    let clean = sanitize_text(text);
    let text = clean.trim();
    if max_chars < 4 || text.chars().nth(max_chars).is_none() {
        return text.chars().take(max_chars).collect();
    }
    let prefix: String = text.chars().take(max_chars - 3).collect();
    format!("{}...", prefix.trim_end())
}

/// Collapse and truncate text for a single-line display.
pub fn sanitize_lsp_single_line(text: &str, max_chars: usize) -> String {
    sanitize_collapsed_line(text, max_chars)
}

/// Whether a workspace-relative path contains no ANSI/control/bidi/newline characters that sanitization would alter.
pub fn is_safe_lsp_path(path: &str) -> bool {
    !path.is_empty() && sanitize_single_line(path) == path
}

/// A failure preparing or executing a language server request.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LspError {
    /// Queries were disabled by configuration.
    Disabled,
    /// Invalid configuration or command wrapper output.
    InvalidConfig {
        /// The rule that failed.
        message: String,
    },
    /// The requested file is missing or outside the caller's workspace.
    InvalidPath,
    /// No server was found for this file.
    NoServer,
    /// Server startup was blocked by the workspace policy.
    UntrustedWorkspace {
        /// Policy refusal.
        reason: String,
    },
    /// Provider initialization is still pending.
    Warming,
    /// The pool has already been shut down.
    Shutdown,
    /// The server is in crash backoff.
    Cooldown,
    /// The operation exceeded its budget.
    Timeout,
    /// The provider failed to start.
    SpawnFailed {
        /// Failure reported during startup.
        message: String,
    },
    /// The server did not advertise the requested capability.
    UnsupportedCapability,
    /// The request failed, timed out or returned invalid data.
    RequestFailed,
}

impl LspError {
    pub(crate) fn invalid(message: &str) -> Self {
        Self::InvalidConfig {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for LspError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Disabled => DISABLED_REASON,
            Self::InvalidConfig { message } | Self::SpawnFailed { message } => message,
            Self::InvalidPath => "file outside workspace or missing",
            Self::NoServer => "no language server",
            Self::UntrustedWorkspace { reason } => reason,
            Self::Warming => "server is warming",
            Self::Shutdown => "pool shut down",
            Self::Cooldown => "server in crash cooldown",
            Self::Timeout => "language server request timed out",
            Self::UnsupportedCapability => "unsupported server capability",
            Self::RequestFailed => "language server request failed or timed out",
        })
    }
}

impl std::error::Error for LspError {}

/// Only a ready query can establish that a search found no results.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum LspQueryState<T> {
    /// Completed successfully, possibly with an empty result.
    Ready(T),
    /// The server is starting. Retry later or request a bounded wait.
    Warming,
    /// The query could not run, with an optional explanation.
    Unavailable(Option<String>),
}

impl<T> LspQueryState<T> {
    /// Whether the query completed.
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready(_))
    }
    /// Borrow a completed result.
    pub fn as_ready(&self) -> Option<&T> {
        if let Self::Ready(value) = self {
            Some(value)
        } else {
            None
        }
    }
    /// Take a completed result, discarding any failure reason.
    pub fn into_option(self) -> Option<T> {
        if let Self::Ready(value) = self {
            Some(value)
        } else {
            None
        }
    }
    /// Transform a completed result without losing readiness information.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> LspQueryState<U> {
        match self {
            Self::Ready(value) => LspQueryState::Ready(f(value)),
            Self::Warming => LspQueryState::Warming,
            Self::Unavailable(reason) => LspQueryState::Unavailable(reason),
        }
    }
}

/// Options for one query. By default a cold provider starts in the background.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct QueryOptions<'a> {
    /// Total time for startup, document sync and the request, or the operation default.
    pub timeout: Option<Duration>,
    /// Per-query configuration, if supplied.
    pub config: Option<&'a LspConfig>,
    /// Result limit, subject to the library hard cap.
    pub max_results: usize,
    /// Include the declaration in reference searches.
    pub include_declaration: bool,
    /// Permit starting a cold server.
    pub trigger_warm: bool,
    /// Wait for startup within the query budget.
    pub wait_ready: bool,
}

impl Default for QueryOptions<'_> {
    fn default() -> Self {
        Self {
            timeout: None,
            config: None,
            max_results: MAX_LSP_QUERY_ITEMS,
            include_declaration: true,
            trigger_warm: true,
            wait_ready: false,
        }
    }
}

impl<'a> QueryOptions<'a> {
    pub(crate) fn config(&self) -> &LspConfig {
        static DEFAULT: std::sync::LazyLock<LspConfig> =
            std::sync::LazyLock::new(LspConfig::default);
        self.config.unwrap_or(&DEFAULT)
    }
    /// Set a total query budget.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
    /// Apply per-query configuration.
    #[must_use]
    pub fn with_config(mut self, config: &'a LspConfig) -> Self {
        self.config = Some(config);
        self
    }
    /// Limit the number of results.
    #[must_use]
    pub fn with_max_results(mut self, max_results: usize) -> Self {
        self.max_results = max_results;
        self
    }
    /// Choose whether references include declarations.
    #[must_use]
    pub fn with_include_declaration(mut self, include_declaration: bool) -> Self {
        self.include_declaration = include_declaration;
        self
    }
    /// Allow or prevent cold starts.
    #[must_use]
    pub fn with_trigger_warm(mut self, trigger_warm: bool) -> Self {
        self.trigger_warm = trigger_warm;
        self
    }
    /// Choose whether to wait for initialization.
    #[must_use]
    pub fn with_wait_ready(mut self, wait_ready: bool) -> Self {
        self.wait_ready = wait_ready;
        self
    }
}

/// Workspace-relative queries. Cursor inputs use zero-based lines and UTF-16 columns.
/// Methods that cannot be provided report unavailability rather than empty results.
pub trait LspBridge: Send + Sync {
    /// Resolve the per-query enable switch against the host default.
    fn is_enabled(&self, config: &LspConfig) -> bool {
        config.enabled.unwrap_or(true)
    }

    /// Find definitions.
    fn goto_definition(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspLocation>> {
        LspQueryState::Unavailable(None)
    }

    /// Find type definitions.
    fn goto_type_definition(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspLocation>> {
        LspQueryState::Unavailable(None)
    }

    /// Find implementations.
    fn goto_implementation(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspLocation>> {
        LspQueryState::Unavailable(None)
    }

    /// Find references.
    fn find_references(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspLocation>> {
        LspQueryState::Unavailable(None)
    }

    /// Get hover text, or a ready `None` when no hover exists.
    fn hover_info(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _opts: &QueryOptions<'_>,
    ) -> LspQueryState<Option<String>> {
        LspQueryState::Unavailable(None)
    }

    /// List symbols in a document.
    fn document_symbols(
        &self,
        _root: &str,
        _rel_path: &str,
        _opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspDocumentSymbol>> {
        LspQueryState::Unavailable(None)
    }

    /// Search the workspace selected by an anchor document.
    fn workspace_symbols(
        &self,
        _root: &str,
        _rel_path: &str,
        _query: &str,
        _opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspWorkspaceSymbol>> {
        LspQueryState::Unavailable(None)
    }

    /// Find callers of the symbol at the cursor.
    fn incoming_call_edges(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspCallEdge>> {
        LspQueryState::Unavailable(None)
    }

    /// Find calls made by the symbol at the cursor.
    fn outgoing_call_edges(
        &self,
        _root: &str,
        _rel_path: &str,
        _line: usize,
        _character: usize,
        _opts: &QueryOptions<'_>,
    ) -> LspQueryState<Vec<LspCallEdge>> {
        LspQueryState::Unavailable(None)
    }

    /// Synchronize full text with already-warm servers; return the number sent.
    fn sync_warm_documents(
        &self,
        root: &str,
        files: &[(&str, &str)],
        opts: &QueryOptions<'_>,
    ) -> usize;

    /// Request diagnostics, preserving provider identity and generation.
    fn warm_diagnostics(
        &self,
        root: &str,
        file_path: &str,
        opts: &QueryOptions<'_>,
    ) -> LspDiagnosticsState;

    /// Locate an identifier on disk without starting a server.
    fn resolve_symbol(
        &self,
        root: &str,
        path: &str,
        name: &str,
        _opts: &QueryOptions<'_>,
    ) -> Option<(usize, usize)> {
        crate::resolve_symbol(root, path, name)
    }

    /// Notify running providers about changes on disk.
    fn notify_files_changed(
        &self,
        _root: &str,
        _paths: &[&str],
        _opts: &QueryOptions<'_>,
    ) -> usize {
        0
    }

    /// Close unpinned documents and discard their cached diagnostics.
    fn close_documents(&self, _root: &str, _paths: &[&str], _opts: &QueryOptions<'_>) -> usize {
        0
    }

    /// Retire the language provider so the next query starts a fresh process.
    fn restart(&self, _root: &str, _language: &str, _opts: &QueryOptions<'_>) {}
}
