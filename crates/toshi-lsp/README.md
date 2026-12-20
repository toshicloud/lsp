# toshi-lsp

A headless Language Server Protocol client pool with bounded requests, idle
eviction, crash backoff and process cleanup. Import `LspBridge` for the query
methods on `WarmLspPool`.

```rust,no_run
use std::time::Duration;
use toshi_lsp::{LspBridge, QueryOptions, WarmLspPool};

fn main() {
    let pool = WarmLspPool::from_env();
    let opts = QueryOptions::default().with_timeout(Duration::from_secs(5)).with_wait_ready(true);
    let root = ".";
    let file = "src/lib.rs";
    let result = pool.warm_diagnostics(root, file, &opts);
    println!("{result:?}");
    pool.shutdown();
}
```

By default semantic queries start a cold provider and report `Warming`.
Use `with_wait_ready(true)` to wait within the query budget or
`with_trigger_warm(false)` for a warm-only query. Document synchronization
never launches a server. Input
positions are zero-based lines and UTF-16 columns. Location and symbol results
use one-based lines and zero-based UTF-16 columns; diagnostic lines and columns
are both one-based.

## Migrating from 0.1

- Pass `&QueryOptions` instead of positional timeouts, trigger flags, caps
  and `*_with_config` variants. For example, replace
  `pool.warm_diagnostics(root, file, timeout, true)` with
  `pool.warm_diagnostics(root, file, &QueryOptions::default().with_timeout(timeout))`.
- Semantic methods now return `LspQueryState<T>`. Match `Ready(items)`,
  `Warming` and `Unavailable(reason)` separately, with a wildcard for future
  variants. `Ready(None)` means no hover; a timeout is unavailable. Use
  `as_ready()` to borrow or `map()` to transform a result. Standalone client
  semantic methods and `ensure_ready` now return `Result<_, LspError>`.
- Use `LspBridge` for `restart`, `notify_files_changed`, `close_documents`
  and `resolve_symbol`. Supply `&QueryOptions` as the last argument.
- Construct pool settings with `LspPoolConfig::default()` or `from_env()`
  and `with_*` methods. Use `pool.status()` to inspect client generations,
  languages, PIDs, idle durations, pending launches and sampled memory.
  `with_max_total_rss_bytes` enables soft LRU eviction on Linux. Only
  provider leaders are sampled, not descendants. Other platforms ignore it.
- A trusted host may supply `with_spawn_hook(Arc::new(my_hook))`. The
  `SpawnHook` receives a `SpawnContext` and mutable `CommandSpec` after trust
  checks and environment filtering. Preserve protocol stdio and return an
  error to veto a launch. The child starts with only the supplied environment.
  Linux no-new-privileges remains active; setuid-based wrappers cannot elevate.

For example, with `use toshi_lsp::{LspBridge, LspQueryState, QueryOptions};`:

```rust,ignore
let opts = QueryOptions::default().with_max_results(10).with_include_declaration(false);
match pool.find_references(root, file, 0, 0, &opts) {
    LspQueryState::Ready(items) => println!("{} references", items.len()),
    LspQueryState::Warming => println!("retry when ready"),
    LspQueryState::Unavailable(reason) => eprintln!("{reason:?}"),
    _ => {}
}
```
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
