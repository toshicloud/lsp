# Toshi LSP

Keep language servers running between queries without an editor. The
[toshi-lsp library](crates/toshi-lsp) syncs documents, handles push and pull
diagnostics, and queries definitions, references, hover text, document symbols
and incoming calls. The [toshi-lsp CLI](crates/toshi-lsp-cli) supports one-shot JSON queries, a warm Unix socket daemon and an MCP stdio server.

Install a language server on `PATH`: rust-analyzer, gopls, basedpyright or
pyright, or typescript-language-server. No servers are bundled.

## CLI

```sh
cargo run --bin toshi-lsp -- detect .
cargo run --bin toshi-lsp -- diagnostics . crates/toshi-lsp/src/lib.rs
cargo run --bin toshi-lsp -- symbols . crates/toshi-lsp/src/pool/mod.rs
```

## Library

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

Use the same pool for subsequent queries. In a latency-sensitive application,
omit `.with_wait_ready(true)` to
start a cold provider in the background. A warming or unavailable provider is
not a clean diagnostics result.

## Upgrading to 0.2

Queries take `QueryOptions` and return explicit readiness states. See the
[library migration guide](crates/toshi-lsp/README.md#migrating-from-01)
and [CLI output and daemon examples](crates/toshi-lsp-cli/README.md).
The CLI now prints tagged results instead of bare arrays or null.

## Development

Run `cargo test --workspace` with Python 3 available for the test servers.

Dual-licensed under Apache-2.0 or MIT.
