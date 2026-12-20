# toshi-lsp-cli

Install from the repository root with `cargo install --path crates/toshi-lsp-cli`.
Each command prints JSON and shuts down its server before returning.

```text
toshi-lsp detect <root>
toshi-lsp diagnostics <root> <file>
toshi-lsp symbols <root> <file>
toshi-lsp definition <root> <file> [line col]
toshi-lsp references <root> <file> [line col]
toshi-lsp hover <root> <file> [line col]
toshi-lsp callers <root> <file> [line col]
```

`detect` lists configured or discoverable commands by extension without
starting a server. It does not check project compatibility. Supply a file
relative to the root and a zero-based line and UTF-16 column (default: 0 0).
References include the declaration. Semantic queries can return an empty
array or null when the provider lacks a capability or times out.

Use `--help` for usage. Exit status is 0 for success, 1 for an unavailable
provider or failed operation, and 2 for invalid arguments.

Dual-licensed under Apache-2.0 or MIT.
