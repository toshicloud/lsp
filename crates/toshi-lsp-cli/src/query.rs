//! Shared request validation and dispatch for direct, socket and stdio queries.
use std::io::{self, BufRead, Read};
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use toshi_lsp::{
    LspBridge, LspPoolConfig, LspQueryState, QueryOptions, ServerCatalog, WarmLspPool,
};

pub const METHODS: &[&str] = &[
    "detect",
    "diagnostics",
    "definition",
    "type_definition",
    "implementation",
    "references",
    "hover",
    "symbols",
    "workspace_symbols",
    "callers",
    "outgoing_callers",
];
pub const MAX_TIMEOUT_MS: u64 = 300_000;

pub fn read_line(input: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    const LIMIT: usize = toshi_lsp::protocol::MAX_FRAME_BYTES;
    let mut line = Vec::new();
    let n = input.take(LIMIT as u64 + 1).read_until(b'\n', &mut line)?;
    if n > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    Ok((n > 0).then_some(line))
}

pub fn positional(method: &str) -> bool {
    !matches!(
        method,
        "detect" | "diagnostics" | "symbols" | "workspace_symbols"
    )
}

pub fn schema(method: &str) -> Value {
    let mut fields = json!({
        "root":{"type":"string","minLength":1,"description":"Workspace directory"},
        "timeout_ms":{"type":"integer","minimum":1,"maximum":MAX_TIMEOUT_MS},
        "wait_ready":{"type":"boolean"}
    });
    let mut required = vec!["root"];
    if method != "detect" {
        fields["file"] =
            json!({"type":"string","minLength":1,"description":"Workspace-relative file"});
        required.push("file");
    }
    if positional(method) {
        fields["line"] = json!({"type":"integer","minimum":0,"description":"Zero-based line"});
        fields["col"] =
            json!({"type":"integer","minimum":0,"description":"Zero-based UTF-16 column"});
        fields["symbol"] =
            json!({"type":"string","minLength":1,"description":"Identifier instead of a position"});
    } else if method == "workspace_symbols" {
        fields["query"] = json!({"type":"string"});
    }
    json!({"type":"object","properties":fields,"required":required,"additionalProperties":false})
}

fn detect(root: &str) -> Value {
    let config = LspPoolConfig::from_env();
    let catalog = ServerCatalog {
        overrides: config.overrides,
        allow_path_discovery: config.allow_path_discovery,
    };
    let mut result = serde_json::Map::new();
    for (ext, spec) in catalog.detect(Path::new(root)) {
        result.insert(
            ext,
            json!({"id":spec.id,"language_id":spec.language_id,"command":spec.command}),
        );
    }
    json!(LspQueryState::Ready(result))
}

pub fn execute(pool: &WarmLspPool, method: &str, params: &Value) -> Result<Value, &'static str> {
    if !METHODS.contains(&method) {
        return Err("unknown query");
    }
    let fields = schema(method);
    let args = params.as_object().ok_or("expected an argument object")?;
    for (name, value) in args {
        let field = &fields["properties"][name];
        let valid = match field["type"].as_str() {
            Some("string") => value
                .as_str()
                .is_some_and(|s| !s.contains('\0') && (name == "query" || !s.is_empty())),
            Some("integer") => value.as_u64().is_some_and(|v| usize::try_from(v).is_ok()),
            Some("boolean") => value.is_boolean(),
            _ => false,
        };
        if !valid {
            return Err("invalid query argument");
        }
    }
    let root = params["root"].as_str().ok_or("missing root")?;
    let timeout = params["timeout_ms"].as_u64().unwrap_or(5000);
    if !(1..=MAX_TIMEOUT_MS).contains(&timeout) {
        return Err("invalid timeout");
    }
    if method == "detect" {
        let Ok(dir) = Path::new(root).canonicalize() else {
            return Err("invalid root");
        };
        if !dir.is_dir() {
            return Err("expected a directory");
        }
        return Ok(detect(dir.to_str().ok_or("invalid path")?));
    }
    let file = params["file"].as_str().ok_or("missing file")?;
    let opts = QueryOptions::default()
        .with_timeout(Duration::from_millis(timeout))
        .with_wait_ready(params["wait_ready"].as_bool().unwrap_or(false));
    let (line, col) = if let Some(name) = params["symbol"].as_str() {
        if args.contains_key("line") || args.contains_key("col") {
            return Err("use a symbol or a position");
        }
        let Some(position) = pool.resolve_symbol(root, file, name, &opts) else {
            return Ok(json!({"Unavailable":"identifier not found"}));
        };
        position
    } else {
        if args.contains_key("line") != args.contains_key("col") {
            return Err("expected both line and col");
        }
        (
            params["line"].as_u64().unwrap_or(0) as usize,
            params["col"].as_u64().unwrap_or(0) as usize,
        )
    };
    Ok(match method {
        "diagnostics" => json!(pool.warm_diagnostics(root, file, &opts)),
        "symbols" => json!(pool.document_symbols(root, file, &opts)),
        "workspace_symbols" => {
            json!(pool.workspace_symbols(root, file, params["query"].as_str().unwrap_or(""), &opts))
        }
        "definition" => json!(pool.goto_definition(root, file, line, col, &opts)),
        "type_definition" => json!(pool.goto_type_definition(root, file, line, col, &opts)),
        "implementation" => json!(pool.goto_implementation(root, file, line, col, &opts)),
        "references" => json!(pool.find_references(root, file, line, col, &opts)),
        "hover" => json!(pool.hover_info(root, file, line, col, &opts)),
        "callers" => json!(pool.incoming_call_edges(root, file, line, col, &opts)),
        "outgoing_callers" => json!(pool.outgoing_call_edges(root, file, line, col, &opts)),
        _ => return Err("unknown query"),
    })
}
