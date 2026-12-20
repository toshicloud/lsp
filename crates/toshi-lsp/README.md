# toshi-lsp

A headless Language Server Protocol client pool with bounded requests, idle
eviction, crash backoff and process cleanup. Import `LspBridge` for the query
methods on `WarmLspPool`.

```rust,no_run
use std::time::Duration;
use toshi_lsp::{LspBridge, LspConfig, WarmLspPool};

fn main() -> Result<(), String> {
    let pool = WarmLspPool::from_env();
    let config = LspConfig::default();
    let root = ".";
    let file = "src/lib.rs";
    pool.ensure_ready(root, file, &config)?;
    let result = pool.warm_diagnostics(root, file, Duration::from_secs(5), false);
    println!("{result:?}");
    pool.shutdown();
    Ok(())
}
```

Semantic queries can start a server but return empty results while it warms.
Incoming calls and document synchronization only use warm servers. Input
positions are zero-based lines and UTF-16 columns. Location and symbol results
use one-based lines and zero-based UTF-16 columns; diagnostic lines and columns
are both one-based.

## Configuration and trust

- `WarmLspPool::from_env()` enables discovery by default. Set `TOSHI_LSP=0` to
  disable it. An explicit `LspConfig.enabled` overrides that default.
- `TOSHI_LSP_SERVERS` accepts JSON keyed by extension, for example
  `{"go":{"command":"gopls","args":[]}}`. Per-query `LspConfig.servers`
  entries take precedence. Validate external configurations with
  `LspConfig::validate` and only use commands from trusted sources.
- The pool confines file queries to the supplied root, filters child
  environments and restricts project-controlled tool execution.
  `TOSHI_LSP_TRUSTED_ROOTS` is a platform-separated list of absolute paths.
  Adding a directory relaxes restrictions for it and its descendants.
  Language servers are local processes, **not sandboxed**. Do not expose
  the pool to callers that are not allowed to start host processes.
- Treat server output as untrusted. Use `sanitize_lsp_single_line` or
  `sanitize_lsp_multiline` before displaying diagnostic text.

For a process-wide instance use `shared_lsp_pool()` and call
`shutdown_if_started()` at exit. Independently constructed pools shut down on drop.

Dual-licensed under Apache-2.0 or MIT.
