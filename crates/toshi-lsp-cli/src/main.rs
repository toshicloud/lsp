#![forbid(unsafe_code)]

#[cfg(unix)]
mod daemon;
mod mcp;
mod query;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Value, json};
use toshi_lsp::{LspPoolConfig, WarmLspPool};

const HELP: &str = "Usage:
  toshi-lsp detect <root>
  toshi-lsp diagnostics|symbols <root> <file>
  toshi-lsp workspace-symbols <root> <file> [query]
  toshi-lsp definition|type-definition|implementation|references|hover|callers|outgoing-callers <root> <file> [line col]
  toshi-lsp daemon [start] [--idle-timeout SECS] [--max-rss-mb MB] [--trusted DIR]... [--socket PATH]
  toshi-lsp daemon status|stop [--socket PATH]
  toshi-lsp mcp [--max-rss-mb MB] [--trusted DIR]...

Query options: --wait-ready --timeout SECS|Nms --trusted DIR (repeatable) --socket PATH
Files are relative to the workspace root. Positions default to 0 0 and use
zero-based lines and UTF-16 columns. Results are JSON.
Exit codes: 0 success, 1 warming, unavailable or failed, 2 invalid arguments.";

#[derive(Default)]
struct Args {
    words: Vec<String>,
    socket: Option<PathBuf>,
    trusted: Vec<PathBuf>,
    timeout_ms: Option<u64>,
    wait_ready: bool,
    idle: Option<Duration>,
    max_rss: Option<u64>,
}

fn timeout(text: &str) -> Option<u64> {
    let ms = if let Some(ms) = text.strip_suffix("ms") {
        ms.parse().ok()?
    } else {
        text.strip_suffix('s')
            .unwrap_or(text)
            .parse::<u64>()
            .ok()?
            .checked_mul(1000)?
    };
    (1..=query::MAX_TIMEOUT_MS).contains(&ms).then_some(ms)
}

impl Args {
    fn parse(args: impl IntoIterator<Item = String>) -> Option<Self> {
        let mut args = args.into_iter();
        let mut result = Self::default();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--wait-ready" => result.wait_ready = true,
                "--timeout" => result.timeout_ms = Some(timeout(&args.next()?)?),
                "--socket" => result.socket = Some(PathBuf::from(args.next()?)),
                "--trusted" => {
                    let path = PathBuf::from(args.next()?).canonicalize().ok()?;
                    if !path.is_dir() {
                        return None;
                    }
                    result.trusted.push(path);
                }
                "--idle-timeout" => {
                    result.idle = Some(Duration::from_secs(args.next()?.parse().ok()?))
                }
                "--max-rss-mb" => {
                    result.max_rss =
                        Some(args.next()?.parse::<u64>().ok()?.checked_mul(1024 * 1024)?)
                }
                _ if arg.starts_with('-') => return None,
                _ => result.words.push(arg),
            }
        }
        let command = result.words.first()?.as_str();
        if result.socket.is_some() && command != "daemon" && !result.trusted.is_empty() {
            // A client cannot widen the resident process's trust policy.
            return None;
        }
        if command == "daemon" || command == "mcp" {
            if result.timeout_ms.is_some() || result.wait_ready {
                return None;
            }
            if command == "mcp"
                && (result.words.len() != 1 || result.socket.is_some() || result.idle.is_some())
            {
                return None;
            }
            if command == "daemon" {
                match result.words.get(1).map(String::as_str) {
                    None | Some("start") => (),
                    Some("status" | "stop")
                        if result.trusted.is_empty()
                            && result.idle.is_none()
                            && result.max_rss.is_none() => {}
                    _ => return None,
                }
                if result.words.len() > 2 {
                    return None;
                }
            }
        } else if result.idle.is_some() || result.max_rss.is_some() {
            return None;
        }
        Some(result)
    }

    fn pool(&self) -> WarmLspPool {
        let mut config = LspPoolConfig::from_env();
        config.trusted_roots.extend(self.trusted.iter().cloned());
        config.max_total_rss_bytes = self.max_rss;
        if let Some(ms) = self.timeout_ms {
            config.connect_timeout = Duration::from_millis(ms);
        }
        WarmLspPool::with_config(config)
    }

    fn request(&self) -> Option<(String, Value)> {
        let method = self.words.first()?.replace('-', "_");
        if !query::METHODS.contains(&method.as_str()) {
            return None;
        }
        let root = self.words.get(1)?;
        let mut params = json!({"root":root,"timeout_ms":self.timeout_ms.unwrap_or(5000),
            "wait_ready": self.wait_ready || self.socket.is_none()});
        let rest = &self.words[2..];
        match rest {
            [] if method == "detect" => (),
            [file, args @ ..] if method != "detect" => {
                params["file"] = json!(file);
                match args {
                    [] => (),
                    [query] if method == "workspace_symbols" => params["query"] = json!(query),
                    [line, col] if query::positional(&method) => {
                        params["line"] = json!(line.parse::<usize>().ok()?);
                        params["col"] = json!(col.parse::<usize>().ok()?);
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
        Some((method, params))
    }
}

fn run(args: Args) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match args.words[0].as_str() {
        "mcp" => mcp::serve(&args.pool())?,
        #[cfg(unix)]
        "daemon" => daemon::run(&args)?,
        #[cfg(not(unix))]
        "daemon" => return Err("Unix sockets are not supported here".into()),
        _ => {
            let Some((method, mut params)) = args.request() else {
                return Ok(usage());
            };
            let result = if let Some(path) = &args.socket {
                #[cfg(unix)]
                {
                    params["root"] = json!(std::path::absolute(&args.words[1])?);
                    daemon::request(path, &method, params)?
                }
                #[cfg(not(unix))]
                return Err("Unix sockets are not supported here".into());
            } else {
                query::execute(&args.pool(), &method, &params)?
            };
            println!("{result}");
            if result.get("Ready").is_none() {
                return Ok(ExitCode::FAILURE);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn usage() -> ExitCode {
    eprintln!("{HELP}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "-h" || flag == "--help") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let Some(args) = Args::parse(args) else {
        return usage();
    };
    run(args).unwrap_or_else(|err| {
        eprintln!("toshi-lsp: {err}");
        ExitCode::FAILURE
    })
}

#[test]
fn parses_bounded_timeout_and_repeated_trust() {
    let args = Args::parse(
        [
            "hover",
            ".",
            "file.rs",
            "--trusted",
            ".",
            "--timeout",
            "45ms",
            "--wait-ready",
            "--trusted",
            ".",
        ]
        .map(String::from),
    )
    .unwrap();
    assert!(args.wait_ready);
    assert_eq!(args.timeout_ms, Some(45));
    assert_eq!(args.trusted.len(), 2);
    assert!(args.trusted.iter().all(|p| p.is_absolute()));
    assert_eq!(timeout("3"), Some(3000));
    assert_eq!(timeout("2s"), Some(2000));
    assert_eq!(timeout("0ms"), None);
    assert_eq!(timeout("9999999999999999999"), None);
}
