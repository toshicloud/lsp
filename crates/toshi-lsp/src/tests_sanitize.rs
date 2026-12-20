//! Public output fields must be safe to display without another cleanup pass.

use crate::protocol::{call_edge, diagnostics, path_to_file_uri};
use crate::tests_reliability::Fixture;
use crate::{DiagnosticSeverity, MAX_SYMBOL_NAME_CHARS, sanitize_lsp_multiline};
use serde_json::json;
use std::fs;

const HIDDEN: &str = "\x1b[31m\u{202e}\u{e0041}\x1b[0m";

#[test]
fn call_edges_clean_both_symbols_and_reject_unsafe_paths() {
    let dir = Fixture::new();
    let path = dir.0.join("src.rs");
    fs::write(&path, "").unwrap();
    let name = format!("fn{HIDDEN}\n{}", "界".repeat(300));
    let item = json!({"uri":path_to_file_uri(&path),"name":name,"range":{"start":{"line":0}}});
    let mut call = json!({"from":item});
    let edge = call_edge(&dir.0, &item, "src.rs", &call).unwrap();
    let expected = format!("fn {}…", "界".repeat(MAX_SYMBOL_NAME_CHARS - 4));
    assert_eq!(edge.caller_symbol.as_ref(), Some(&expected));
    assert_eq!(edge.callee_symbol, expected);

    let unsafe_path = "bad\u{202e}.rs";
    assert!(call_edge(&dir.0, &item, unsafe_path, &call).is_none());
    let path = dir.0.join(unsafe_path);
    fs::write(&path, "").unwrap();
    call["from"]["uri"] = path_to_file_uri(&path).into();
    assert!(call_edge(&dir.0, &item, "src.rs", &call).is_none());
}

#[test]
fn diagnostic_fields_are_bounded_by_characters_and_paths_are_checked() {
    let raw = format!("a{HIDDEN}\n{}", "é".repeat(600));
    let values = json!([{"code":raw,"message":raw,"range":{"start":{"line":1,"character":0}}},
        {"code":42,"message":"ok","severity":null,"range":{"start":{"line":0,"character":0}}}]);
    let items = diagnostics("src.rs", &values).unwrap();
    assert_eq!(items[0].code, Some(format!("a {}…", "é".repeat(61))));
    assert_eq!(items[0].message, format!("a {}…", "é".repeat(509)));
    assert_eq!(items[1].code.as_deref(), Some("42"));
    assert_eq!(items[0].severity, DiagnosticSeverity::Error);
    assert_eq!(items[1].severity, items[0].severity);
    for path in ["a\nb", "a\x1b[31m", "a\u{202e}", "a\u{e0041}"] {
        assert!(diagnostics(path, &values).is_none());
    }
}

#[test]
fn hover_strips_hidden_comments_and_inline_images_but_keeps_links_and_code() {
    let visible = "[docs](guide)\n~~~rust\nlet a = vec![1];\n~~~";
    let raw = format!(
        "a<!{HIDDEN}--hidden\ntext-->b![label [nested]](https://example.org/a(b))c\n{visible}<!--unclosed"
    );
    assert_eq!(sanitize_lsp_multiline(&raw, 512), format!("abc\n{visible}"));
    assert_eq!(sanitize_lsp_multiline("ok ![alt](unfinished", 512), "ok");
}
