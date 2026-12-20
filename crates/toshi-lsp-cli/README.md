# toshi-lsp-cli

Install with `cargo install --path crates/toshi-lsp-cli`. Language servers
must be installed separately on `PATH`.

```text
toshi-lsp detect <root>
toshi-lsp diagnostics|symbols <root> <file>
toshi-lsp workspace-symbols <root> <file> [query]
toshi-lsp definition|type-definition|implementation|references|hover|callers|outgoing-callers <root> <file> [line col]
```

`detect` lists available commands by extension without starting a server.
Supply a workspace-relative file and a zero-based line and UTF-16 column
(default `0 0`). References include the declaration. Workspace symbols use
the file to select a language server.

## Query options and output

- `--timeout 10` or `--timeout 250ms` sets the query budget (default five
  seconds, maximum five minutes). One-shot queries wait for startup. With
  `--socket PATH`, use `--wait-ready` to wait instead of returning `"Warming"`.
- `--trusted DIR` adds an explicitly trusted workspace. Repeat for multiple
  roots. Pass this to the process launching servers, not a socket client.
  Never trust unfamiliar projects: a language server may run project code.
- Queries print a tagged JSON state, for example `{"Ready":[]}`, `"Warming"`
  or `{"Unavailable":"no language server"}`. Diagnostics include provider
  metadata in `Ready` and a server name in `Warming`. Only `Ready` means a
  result is complete. Exit codes: 0 success, 1 not ready or failed, 2 usage.

## Warm daemon (Unix)

Run in the foreground, then send queries from another terminal:

```sh
toshi-lsp daemon start --socket "$HOME/.cache/toshi-lsp/daemon.sock" --idle-timeout 600 --max-rss-mb 1024
toshi-lsp hover . src/lib.rs 0 0 --socket "$HOME/.cache/toshi-lsp/daemon.sock" --wait-ready
toshi-lsp daemon status --socket "$HOME/.cache/toshi-lsp/daemon.sock"
toshi-lsp daemon stop --socket "$HOME/.cache/toshi-lsp/daemon.sock"
```

`daemon` is shorthand for `daemon start`. The default socket is
`$XDG_RUNTIME_DIR/toshi-lsp/daemon.sock` or `$HOME/.cache/toshi-lsp/daemon.sock`.
Use a private directory owned by your user (0700). The socket is 0600 and
both peers check the other user's ID. Unsupported platforms fail closed.
Use `daemon stop` for orderly process cleanup. Idle shutdown defaults to
600 seconds. `--max-rss-mb` sets a soft Linux limit in MiB for server
leaders, not their descendants. It is ignored on other platforms.

Each connection takes one newline-delimited JSON request and reply.
For example, `{"id":1,"method":"status","params":{}}` returns an envelope
with `id`, `ok`, and `result` or `error`. Methods are `ping`, `status`,
`stop` and the query names below without the `lsp_` prefix. Use absolute
roots when writing a socket client.

## MCP stdio

Run `toshi-lsp mcp` as a local MCP server. It keeps one pool until stdin
closes. Only JSON-RPC replies go to stdout. Configure trust and RSS limits
on the command line, never in tool arguments.

Tools: `lsp_detect`, `lsp_diagnostics`, `lsp_definition`, `lsp_type_definition`,
`lsp_implementation`, `lsp_references`, `lsp_hover`, `lsp_symbols`,
`lsp_workspace_symbols`, `lsp_callers`, `lsp_outgoing_callers`.

Arguments include `root`, `file` (except for detection), `wait_ready` and
`timeout_ms`. Position queries accept `line` and `col`, or `symbol` for a
textual identifier lookup. Workspace symbol searches accept `query`.
Tool text contains the same tagged JSON as CLI queries.

Dual-licensed under Apache-2.0 or MIT.