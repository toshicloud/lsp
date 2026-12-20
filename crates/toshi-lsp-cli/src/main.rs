#![forbid(unsafe_code)]

use std::env;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Value, json};
use toshi_lsp::{
    ENV_LSP_SERVERS, LspBridge, LspConfig, LspDiagnosticsState, MAX_LSP_QUERY_ITEMS, ServerCatalog,
    WarmLspPool, parse_server_overrides,
};

const HELP: &str = "Usage:
  toshi-lsp detect <root>
  toshi-lsp diagnostics <root> <file>
  toshi-lsp symbols <root> <file>
  toshi-lsp definition|references|hover|callers <root> <file> [line col]

Files are relative to the workspace root. Positions default to 0 0 and use
zero-based lines and UTF-16 columns. Results are JSON.
Exit codes: 0 success, 1 unavailable or failed, 2 invalid arguments.";

fn detect(root: &str) -> Result<Value, String> {
    let root = Path::new(root).canonicalize().map_err(|e| e.to_string())?;
    if !root.is_dir() {
        return Err("root is not a directory".into());
    }
    let raw = env::var(ENV_LSP_SERVERS).unwrap_or_default();
    let catalog = ServerCatalog {
        overrides: parse_server_overrides(&raw),
        allow_path_discovery: true,
    };
    let mut result = serde_json::Map::new();
    for (ext, spec) in catalog.detect(&root) {
        result.insert(
            ext,
            json!({
                "id": spec.id,
                "language_id": spec.language_id,
                "command": spec.command,
            }),
        );
    }
    Ok(Value::Object(result))
}

fn query(command: &str, root: &str, file: &str, line: usize, col: usize) -> Result<Value, String> {
    let pool = WarmLspPool::from_env();
    let config = LspConfig::default();
    pool.ensure_ready(root, file, &config)?;
    let limit = MAX_LSP_QUERY_ITEMS;
    Ok(match command {
        "diagnostics" => match pool.warm_diagnostics(root, file, Duration::from_secs(5), false) {
            LspDiagnosticsState::Ready { diagnostics, .. } => json!(diagnostics),
            LspDiagnosticsState::Unavailable { reason } => return Err(reason),
            LspDiagnosticsState::Warming { server } => return Err(format!("{server} is warming")),
        },
        "definition" => json!(pool.goto_definition(root, file, line, col, &config)),
        "references" => json!(pool.find_references(root, file, line, col, true, limit, &config)),
        "hover" => json!(pool.hover_info(root, file, line, col, &config)),
        "symbols" => json!(pool.document_symbols(root, file, limit, &config)),
        "callers" => json!(pool.incoming_call_edges(root, file, line, col)),
        _ => unreachable!(),
    })
}

fn usage() -> ExitCode {
    eprintln!("{HELP}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["--help" | "-h"] => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        ["detect", root] => detect(root),
        [command @ ("diagnostics" | "symbols"), root, file] => query(command, root, file, 0, 0),
        [
            command @ ("definition" | "references" | "hover" | "callers"),
            root,
            file,
            pos @ ..,
        ] => {
            let (line, col) = match pos {
                [] => (0, 0),
                [line, col] => match (line.parse(), col.parse()) {
                    (Ok(line), Ok(col)) => (line, col),
                    _ => return usage(),
                },
                _ => return usage(),
            };
            query(command, root, file, line, col)
        }
        _ => return usage(),
    };
    match result {
        Ok(value) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("toshi-lsp: {err}");
            ExitCode::FAILURE
        }
    }
}
