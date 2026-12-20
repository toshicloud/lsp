# Toshi LSP

Keep language servers running between queries without an editor. The
[toshi-lsp library](crates/toshi-lsp) syncs documents, handles push and pull
diagnostics, and queries definitions, references, hover text, document symbols
and incoming calls. The [toshi-lsp CLI](crates/toshi-lsp-cli) runs one query
per invocation and prints JSON.

Install a language server on `PATH`: rust-analyzer, gopls, basedpyright or
pyright, or typescript-language-server. No servers are bundled.

## CLI

```sh
cargo run --bin toshi-lsp -- detect .
cargo run --bin toshi-lsp -- diagnostics . crates/toshi-lsp/src/lib.rs
cargo run --bin toshi-lsp -- symbols . crates/toshi-lsp/src/pool.rs
```

## Library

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

Use the same pool for subsequent queries. In a latency-sensitive application,
skip the blocking `ensure_ready` call and pass `true` to `warm_diagnostics` to
start a cold provider in the background. A warming or unavailable provider is
not a clean diagnostics result.

## Development

Run `cargo test --workspace` with Python 3 available for the test servers.

Dual-licensed under Apache-2.0 or MIT.
