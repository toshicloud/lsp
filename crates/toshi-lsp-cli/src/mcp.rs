//! Newline-delimited JSON-RPC on stdio. Only protocol replies go to stdout.
use std::io::{self, Write};

use serde_json::{Value, json};
use toshi_lsp::WarmLspPool;

use crate::query;

fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn handle(pool: &WarmLspPool, req: Value) -> Option<Value> {
    let id = &req["id"];
    if req["jsonrpc"] != "2.0"
        || !req["method"].is_string()
        || !(id.is_null() || id.is_string() || id.is_number())
    {
        return Some(error(&Value::Null, -32600, "Invalid Request"));
    }
    req.get("id")?; // Notifications, including notifications/initialized, have no reply.
    let params = &req["params"];
    if !params.is_null() && !params.is_object() {
        return Some(error(id, -32602, "Invalid params"));
    }
    let result = match req["method"].as_str()? {
        "initialize" => {
            let version = match params["protocolVersion"].as_str() {
                Some("2024-11-05") => "2024-11-05",
                _ => "2025-03-26",
            };
            json!({"protocolVersion":version,"capabilities":{"tools":{}},
                "serverInfo":{"name":"toshi-lsp","version":env!("CARGO_PKG_VERSION")}})
        }
        "ping" => json!({}),
        "tools/list" => {
            let tools: Vec<_> = query::METHODS.iter().map(|method| json!({
                "name":format!("lsp_{method}"),
                "description":format!("{} in a local workspace. Returns Ready, Warming or Unavailable.", method.replace('_', " ")),
                "inputSchema":query::schema(method),
            })).collect();
            json!({"tools":tools})
        }
        "tools/call" => {
            let Some(name) = params["name"].as_str().and_then(|n| n.strip_prefix("lsp_")) else {
                return Some(error(id, -32602, "Unknown tool"));
            };
            match query::execute(pool, name, &params["arguments"]) {
                Ok(value) => json!({"content":[{"type":"text","text":value.to_string()}],
                    "isError":value.get("Unavailable").is_some()}),
                Err(message) => return Some(error(id, -32602, message)),
            }
        }
        _ => return Some(error(id, -32601, "Method not found")),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

pub fn serve(pool: &WarmLspPool) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    while let Some(line) = query::read_line(&mut input)? {
        let reply = match serde_json::from_slice(&line) {
            Ok(req) => handle(pool, req),
            Err(_) => Some(error(&Value::Null, -32700, "Parse error")),
        };
        if let Some(value) = reply {
            writeln!(output, "{value}")?;
            output.flush()?;
        }
    }
    pool.shutdown();
    Ok(())
}
