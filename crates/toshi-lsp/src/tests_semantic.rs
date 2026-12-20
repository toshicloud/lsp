//! Semantic requests against a real stdio peer, including cold-start and trust boundaries.
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::{
    LspBridge, LspCallEdge, LspConfig, LspLocation, MAX_HOVER_CHARS, MAX_LSP_QUERY_ITEMS,
    MAX_SYMBOL_NAME_CHARS,
};

use crate::client::LspClient;
use crate::detect::ServerSpec;
use crate::pool::{LspPoolConfig, WarmLspPool};
use crate::protocol::path_to_file_uri;

const WAIT: Duration = Duration::from_secs(3);
const SOURCE: &str = "source.py";
const MOCK: &str = r#"
import json, sys
from pathlib import Path

stdin = sys.stdin.buffer
mode = sys.argv[1]
bad = '\x1b[31m\x1b]0;pwn\x07\u202e\U000e0041\x01'
outside = Path('../outside.py').resolve().as_uri()
escape = Path('escape.py').absolute().as_uri()
caller = Path('caller file.py').resolve().as_uri()
docs = {}
pending = {}

def span(n, end=None):
    return dict(start=dict(line=n,character=3), end=dict(line=n if end is None else end,character=7))
def loc(uri, n):
    return dict(uri=uri,range=span(n))
def link(uri, n):
    return dict(targetUri=uri,targetRange=span(n),targetSelectionRange=span(n+1))
def node(name, n, children=None):
    return dict(name=name,kind=12,range=span(n,n+5),children=children or [])
def record(method):
    with open('requests','a') as log:
        print(method,file=log)
def result(msg):
    method = msg['method']
    p = msg.get('params') or {}
    if method == 'initialize':
        caps = p['capabilities']['textDocument']
        assert caps['typeDefinition']['linkSupport'] and caps['implementation']['linkSupport']
        assert 'symbol' in p['capabilities']['workspace']
        assert caps['definition']['linkSupport'] and caps['references'] == {}
        assert caps['hover']['contentFormat'] == ['markdown','plaintext']
        assert caps['documentSymbol']['hierarchicalDocumentSymbolSupport']
        return dict(capabilities={} if mode == 'absent' else dict(
            callHierarchyProvider=mode=='extended', referencesProvider=True, definitionProvider={},
            typeDefinitionProvider=True, implementationProvider={}, workspaceSymbolProvider=True,
            hoverProvider={}, documentSymbolProvider=True))
    if method == 'shutdown':
        return None
    record(method)
    if method == 'workspace/symbol':
        assert p == dict(query='Fo')
        return [dict(name=bad+'Foo',kind=5,location=loc(path,1),detail=bad+'class',
                     containerName='pkg'+bad) for path in (outside,escape,caller,caller)]
    if method == 'callHierarchy/outgoingCalls':
        assert p['item']['name'] == bad+'start'
        return [dict(to=dict(name=bad+'Foo',**loc(path,1)),fromRanges=[span(5)])
                for path in (outside,escape,caller)]
    uri = p['textDocument']['uri']
    assert uri in docs
    if method == 'textDocument/documentSymbol':
        if uri.endswith('flat.py'):
            return [dict(name='unsafe',kind=7,location=loc(outside,1)),
                    dict(name='escape',kind=7,location=loc(escape,2)),
                    dict(name=bad,kind=7,location=loc(uri,3)),
                    dict(name=bad+' Flat ',kind=7,containerName=' top\n'+bad+' level ',
                         detail=bad,location=loc(uri,4))]
        if uri.endswith('deep.py'):
            item = node('bottom',40)
            for i in reversed(range(40)):
                item = node(str(i),i,[item])
            return [item]
        parent = node(bad+' Parent\nClass',0,[node('child',2,[node('leaf',3)]),node('x'*500,4)])
        parent.update(selectionRange=span(1),detail=bad+' type\t info ')
        return [parent] + [node(str(i),i) for i in range(80)]
    n = p['position']['line']
    col = p['position']['character']
    if method == 'textDocument/prepareCallHierarchy':
        return [dict(name=bad+'start',**loc(uri,n))]
    if method == 'textDocument/typeDefinition':
        return [loc(outside,1),link(caller,0),link(caller,0)]
    if method == 'textDocument/implementation':
        return loc(caller,1)
    if method == 'textDocument/definition':
        assert col == 9
        if n == 0: return loc(caller,2)
        if n == 1: return [loc(uri,3),loc(outside,9),loc(caller,5),loc(uri,3)]
        if n == 2: return [link(outside,1),link(escape,2),link(caller,5),
                           dict(targetUri=uri,targetRange=span(7)),link(caller,5)]
        if n == 4: return loc(Path('my  module.py').resolve().as_uri(),0)
        if n == 5: return loc(Path('my\u202e module.py').resolve().as_uri(),0)
        return [loc(uri,i) for i in range(80)]
    if method == 'textDocument/references':
        include = p['context']['includeDeclaration']
        assert col == 5
        # A server ignoring includeDeclaration=false must not create self-edges.
        call = loc(caller,4)
        call['range']['end']['character'] = 9
        callback = loc(caller,5)
        callback['range']['start']['character'] = 11
        callback['range']['end']['character'] = 17
        refs = [loc(outside,6),loc(escape,1),loc(uri,n),call,call,link(uri,n+1),callback]
        return refs + ([loc(caller,i+10) for i in range(80)] if include else [])
    if method == 'textDocument/hover':
        return dict(contents=[
            dict(kind='markdown',value=' **hi**'+bad+'\nnext '),
            dict(language='py'+bad+'thon',value='x = 1'),
            ['text'+bad,' ',dict(language='py',value='f()'+bad),{},'🦀'*3000],
            bad,
            ' plain text ',
            docs[uri],
        ][n])
    raise AssertionError(method)

while True:
    headers = dict(line.decode().strip().split(': ',1) for line in iter(stdin.readline,b'\r\n'))
    msg = json.loads(stdin.read(int(headers['Content-Length'])))
    method = msg['method']
    p = msg.get('params') or {}
    if method == 'exit': break
    if method == 'textDocument/didOpen':
        docs[p['textDocument']['uri']] = p['textDocument']['text']
    if method == 'textDocument/didChange':
        docs[p['textDocument']['uri']] = p['contentChanges'][0]['text']
    if method == '$/cancelRequest':
        record('cancel '+pending.pop(p['id']))
    if 'id' not in msg: continue
    if mode == 'slow' and method in ('textDocument/hover','textDocument/definition'):
        pending[msg['id']] = method
        continue
    data = json.dumps(dict(jsonrpc='2.0',id=msg['id'],result=result(msg))).encode()
    sys.stdout.buffer.write(b'Content-Length: %d\r\n\r\n'%len(data)+data)
"#;

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "semantic-lsp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let ws = Self(dir.canonicalize().unwrap().join("test space"));
        fs::create_dir(&ws.0).unwrap();
        for path in [
            "../outside.py",
            "caller file.py",
            "flat.py",
            "deep.py",
            "file.ts",
            "requests",
        ] {
            fs::write(ws.0.join(path), "").unwrap();
        }
        fs::write(ws.0.join("../server.py"), MOCK).unwrap();
        fs::write(ws.0.join(SOURCE), "# header\n🦀 $f_42()\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("../outside.py", ws.0.join("escape.py")).unwrap();
        ws
    }

    fn root(&self) -> &str {
        self.0.to_str().unwrap()
    }

    fn uri(&self) -> String {
        path_to_file_uri(&self.0.join(SOURCE))
    }

    fn server(&self, id: &str, mode: &str) -> ServerSpec {
        if id != "mock" {
            return crate::tests_security::named_server(self.0.parent().unwrap(), id, MOCK, mode);
        }
        ServerSpec {
            id: id.into(),
            language_id: String::new(),
            command: "python3".into(),
            args: vec![
                "-u".into(),
                self.0.join("../server.py").to_str().unwrap().into(),
                mode.into(),
            ],
            extensions: vec!["py".into(), "ts".into()],
            debounce_ms: 0,
            initialization_options: None,
        }
    }

    fn pool(&self, id: &str, mode: &str) -> WarmLspPool {
        WarmLspPool::with_config(LspPoolConfig {
            allow_path_discovery: false,
            trusted_roots: if id == "mock" {
                vec![self.0.clone()]
            } else {
                vec![]
            },
            overrides: vec![self.server(id, mode)],
            ..Default::default()
        })
    }

    fn requests(&self) -> String {
        fs::read_to_string(self.0.join("requests")).unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.0.parent().unwrap());
    }
}

#[test]
fn explicit_definitions_warm_lazily_and_confine_all_location_shapes() {
    let ws = Workspace::new();
    let pool = ws.pool("mock", "");
    let config = LspConfig::default();
    let query = |line| {
        pool.goto_definition(
            ws.root(),
            SOURCE,
            line,
            9,
            &crate::QueryOptions::default().with_config(&config),
        )
    };
    assert!(matches!(
        pool.incoming_call_edges(
            ws.root(),
            SOURCE,
            1,
            5,
            &crate::QueryOptions::default().with_trigger_warm(false)
        ),
        crate::LspQueryState::Unavailable(_)
    ));
    assert!(!pool.reaper_started());
    assert_eq!(query(0), crate::LspQueryState::Warming);
    let query = |line| query(line).into_option().unwrap();
    assert!(pool.reaper_started());
    assert!(pool.wait_for_start());
    assert_eq!(
        query(0),
        [LspLocation {
            path: "caller file.py".into(),
            line: 3,
            character: 3,
            end_line: 3,
            end_character: 7,
            snippet: None,
        }]
    );
    let paths = |line| {
        query(line)
            .into_iter()
            .map(|loc| (loc.path, loc.line))
            .collect::<Vec<_>>()
    };
    assert_eq!(paths(1), [(SOURCE.into(), 4), ("caller file.py".into(), 6)]);
    assert_eq!(paths(2), [("caller file.py".into(), 7), (SOURCE.into(), 8)]);
    assert_eq!(query(3).len(), MAX_LSP_QUERY_ITEMS);
}

#[test]
fn semantic_paths_preserve_repeated_spaces_and_reject_bidi_instead_of_renaming() {
    let ws = Workspace::new();
    for name in ["my  module.py", "my module.py", "my\u{202e} module.py"] {
        fs::write(ws.0.join(name), "pass").unwrap();
    }
    let pool = ws.pool("mock", "");
    let query = |line| {
        pool.goto_definition(
            ws.root(),
            SOURCE,
            line,
            9,
            &crate::QueryOptions::default().with_config(&LspConfig::default()),
        )
    };
    assert_eq!(query(4), crate::LspQueryState::Warming);
    let query = |line| query(line).into_option().unwrap();
    assert!(pool.wait_for_start());
    assert_eq!(query(4)[0].path, "my  module.py");
    assert!(query(5).is_empty());
}

#[test]
fn references_are_bounded_and_pyright_edges_use_the_synced_utf16_identifier() {
    let ws = Workspace::new();
    fs::write(
        ws.0.join("caller file.py"),
        "\n\n\n\n🦀 target(1)\ncallback = target\n",
    )
    .unwrap();
    fs::write(
        ws.0.join(SOURCE),
        "# header\n🦀 $f_42()\n\n   func::<Vec<T>>\t(1)\n",
    )
    .unwrap();
    let pool = ws.pool("pyright-langserver", "");
    let config = LspConfig::default();
    let refs = |include, cap| {
        pool.find_references(
            ws.root(),
            SOURCE,
            1,
            5,
            &crate::QueryOptions::default()
                .with_include_declaration(include)
                .with_max_results(cap)
                .with_config(&config),
        )
    };
    assert_eq!(refs(true, 0), crate::LspQueryState::Ready(vec![]));
    assert!(!pool.reaper_started());
    assert_eq!(refs(true, 2), crate::LspQueryState::Warming);
    let refs = |include, cap| refs(include, cap).into_option().unwrap();
    assert!(pool.wait_for_start());
    assert_eq!(refs(true, 2), refs(false, 99)[..2]);
    assert_eq!(refs(true, usize::MAX).len(), MAX_LSP_QUERY_ITEMS);
    // The callback assignment is a reference, but not a call edge.
    assert!(
        refs(false, 99)
            .iter()
            .any(|loc| loc.path == "caller file.py" && loc.line == 6)
    );
    let edge = |path: &str, line| LspCallEdge {
        caller_path: path.into(),
        caller_line: line,
        caller_symbol: None,
        callee_path: SOURCE.into(),
        callee_line: 2,
        callee_symbol: "$f_42".into(),
    };
    assert_eq!(
        pool.incoming_call_edges(
            ws.root(),
            SOURCE,
            1,
            5,
            &crate::QueryOptions::default().with_trigger_warm(false)
        )
        .into_option()
        .unwrap(),
        [edge("caller file.py", 5), edge(SOURCE, 4)]
    );
    // The standalone client has the map in open_docs, rather than leased by sync_disk.
    let client = LspClient::spawn_for_root(&ws.0, &ws.server("mock", ""), WAIT, true).unwrap();
    client
        .documents(WAIT)
        .unwrap()
        .sync(&ws.uri(), "python", "\n🦀   other()")
        .unwrap();
    let edges = client
        .incoming_call_edges(&ws.0, &ws.uri(), 1, 5, WAIT)
        .unwrap();
    assert_eq!(edges[0].callee_symbol, "other");
}

#[test]
fn hover_formats_marked_strings_sanitizes_and_syncs_disk_changes() {
    let ws = Workspace::new();
    let pool = ws.pool("mock", "");
    let query = |line| {
        pool.hover_info(
            ws.root(),
            SOURCE,
            line,
            0,
            &crate::QueryOptions::default().with_config(&LspConfig::default()),
        )
    };
    assert_eq!(query(0), crate::LspQueryState::Warming);
    let query = |line| query(line).into_option().unwrap();
    assert!(pool.wait_for_start());
    assert_eq!(query(0).as_deref(), Some("**hi**\nnext"));
    assert_eq!(query(1).as_deref(), Some("```python\nx = 1\n```"));
    let text = query(2).unwrap();
    let prefix = "text\n\n```py\nf()\n```\n\n";
    assert_eq!(
        text,
        format!(
            "{prefix}{}...",
            "🦀".repeat(MAX_HOVER_CHARS - prefix.len() - 3)
        )
    );
    assert_eq!(query(3), None);
    assert_eq!(query(4).as_deref(), Some("plain text"));
    fs::write(ws.0.join(SOURCE), "updated").unwrap();
    assert_eq!(query(5).as_deref(), Some("updated"));
}

#[test]
fn symbols_preserve_depth_first_containers_ranges_and_confine_flat_locations() {
    let ws = Workspace::new();
    let pool = ws.pool("mock", "");
    let query = |file: &str, cap| {
        pool.document_symbols(
            ws.root(),
            file,
            &crate::QueryOptions::default()
                .with_max_results(cap)
                .with_config(&LspConfig::default()),
        )
    };
    assert_eq!(query(SOURCE, 0), crate::LspQueryState::Ready(vec![]));
    assert!(!pool.reaper_started());
    assert_eq!(query(SOURCE, 4), crate::LspQueryState::Warming);
    let query = |file: &str, cap| query(file, cap).into_option().unwrap();
    assert!(pool.wait_for_start());
    let items = query(SOURCE, 4);
    assert_eq!(items.len(), 4);
    let first = &items[0];
    assert_eq!(first.name, "Parent Class");
    assert_eq!(first.detail.as_deref(), Some("type info"));
    assert_eq!(first.container_name, None);
    assert_eq!(
        (
            first.line,
            first.character,
            first.end_line,
            first.end_character
        ),
        (2, 3, 6, 7)
    );
    assert_eq!(items[1].container_name.as_deref(), Some("Parent Class"));
    assert_eq!(items[1].line, 3);
    assert_eq!(items[2].name, "leaf");
    assert_eq!(items[2].container_name.as_deref(), Some("child"));
    assert_eq!(items[3].name.chars().count(), MAX_SYMBOL_NAME_CHARS);
    assert_eq!(query(SOURCE, 100).len(), MAX_LSP_QUERY_ITEMS);
    assert_eq!(query("deep.py", 100).len(), 32);
    let flat = query("flat.py", 20);
    assert_eq!(flat.len(), 1);
    assert_eq!(flat[0].name, "Flat");
    assert_eq!(flat[0].kind, 7);
    assert_eq!(flat[0].line, 5);
    assert_eq!(flat[0].detail, None);
    assert_eq!(flat[0].container_name.as_deref(), Some("top level"));
}

fn assert_unavailable(pool: &WarmLspPool, root: &str, path: &str, config: &LspConfig) {
    assert!(matches!(
        pool.goto_definition(
            root,
            path,
            0,
            9,
            &crate::QueryOptions::default().with_config(config)
        ),
        crate::LspQueryState::Unavailable(_)
    ));
    assert!(matches!(
        pool.goto_type_definition(
            root,
            path,
            0,
            9,
            &crate::QueryOptions::default().with_config(config)
        ),
        crate::LspQueryState::Unavailable(_)
    ));
    assert!(matches!(
        pool.goto_implementation(
            root,
            path,
            0,
            9,
            &crate::QueryOptions::default().with_config(config)
        ),
        crate::LspQueryState::Unavailable(_)
    ));
    assert!(matches!(
        pool.outgoing_call_edges(
            root,
            path,
            0,
            9,
            &crate::QueryOptions::default().with_config(config)
        ),
        crate::LspQueryState::Unavailable(_)
    ));
    assert!(matches!(
        pool.workspace_symbols(
            root,
            path,
            "name",
            &crate::QueryOptions::default()
                .with_max_results(1)
                .with_config(config)
        ),
        crate::LspQueryState::Unavailable(_)
    ));
    assert!(matches!(
        pool.find_references(
            root,
            path,
            1,
            5,
            &crate::QueryOptions::default()
                .with_include_declaration(false)
                .with_max_results(1)
                .with_config(config)
        ),
        crate::LspQueryState::Unavailable(_)
    ));
    assert!(matches!(
        pool.hover_info(
            root,
            path,
            0,
            0,
            &crate::QueryOptions::default().with_config(config)
        ),
        crate::LspQueryState::Unavailable(_)
    ));
    assert!(matches!(
        pool.document_symbols(
            root,
            path,
            &crate::QueryOptions::default()
                .with_max_results(1)
                .with_config(config)
        ),
        crate::LspQueryState::Unavailable(_)
    ));
}

#[test]
fn absent_capabilities_never_send_unsupported_requests() {
    let ws = Workspace::new();
    let pool = ws.pool("mock", "absent");
    let config = LspConfig::default();
    assert_eq!(
        pool.hover_info(
            ws.root(),
            SOURCE,
            0,
            0,
            &crate::QueryOptions::default().with_config(&config)
        ),
        crate::LspQueryState::Warming
    );
    assert!(pool.wait_for_start());
    assert_unavailable(&pool, ws.root(), SOURCE, &config);
    assert!(matches!(
        pool.incoming_call_edges(
            ws.root(),
            SOURCE,
            1,
            5,
            &crate::QueryOptions::default().with_trigger_warm(false)
        ),
        crate::LspQueryState::Unavailable(_)
    ));
    pool.shutdown();
    assert_eq!(ws.requests(), "");
}

#[test]
fn disabled_escaping_and_unsafe_workspaces_never_start_the_reaper() {
    let ws = Workspace::new();
    let config = LspConfig::default();
    let disabled = LspConfig {
        enabled: Some(false),
        ..Default::default()
    };
    let pool = ws.pool("mock", "");
    assert_unavailable(&pool, ws.root(), SOURCE, &disabled);
    assert_unavailable(&pool, ws.root(), "escape.py", &config);
    assert!(!pool.reaper_started());
    fs::write(
        ws.0.join("pyrightconfig.json"),
        r#"{"pythonPath":".venv/bin/python"}"#,
    )
    .unwrap();
    let pyright = ws.pool("pyright-langserver", "");
    assert_unavailable(&pyright, ws.root(), SOURCE, &config);
    assert!(!pyright.reaper_started());
    // No installation is outside this security boundary, even on hosts with global tsc.
    #[cfg(unix)]
    {
        let ts = ws.pool("typescript-language-server", "");
        assert_unavailable(&ts, "/", ws.0.join("file.ts").to_str().unwrap(), &config);
        assert!(!ts.reaper_started());
    }
    assert_eq!(ws.requests(), "");
}

#[test]
fn timed_out_hover_and_definition_cancel_the_matching_requests() {
    let ws = Workspace::new();
    let client = LspClient::spawn_for_root(&ws.0, &ws.server("mock", "slow"), WAIT, true).unwrap();
    let uri = ws.uri();
    let short = Duration::from_millis(50);
    assert!(client.hover_info(&uri, 0, 0, Duration::ZERO).is_err());
    assert!(
        client
            .goto_definition(&ws.0, &uri, 0, 9, Duration::ZERO)
            .is_err()
    );
    assert!(client.hover_info(&uri, 0, 0, short).is_err());
    assert!(client.goto_definition(&ws.0, &uri, 0, 9, short).is_err());
    client.shutdown();
    assert_eq!(
        ws.requests(),
        "cancel textDocument/hover\ncancel textDocument/definition\n"
    );
}

#[test]
fn semantic_extensions_confine_results_and_preserve_caller_coordinates() {
    let ws = Workspace::new();
    fs::write(
        ws.0.join("caller file.py"),
        "first\r  class\x1b[31m Foo\u{202e}\r\nlast",
    )
    .unwrap();
    let pool = ws.pool("mock", "extended");
    let config = LspConfig::default();
    pool.ensure_ready(ws.root(), SOURCE, &config).unwrap();
    let defs = pool
        .goto_type_definition(
            ws.root(),
            SOURCE,
            1,
            5,
            &crate::QueryOptions::default().with_config(&config),
        )
        .into_option()
        .unwrap();
    assert_eq!(defs.len(), 1);
    assert_eq!(defs[0].snippet.as_deref(), Some("class Foo"));
    assert_eq!(
        pool.goto_implementation(
            ws.root(),
            SOURCE,
            1,
            5,
            &crate::QueryOptions::default().with_config(&config)
        )
        .into_option()
        .unwrap(),
        defs
    );
    let edges = pool
        .outgoing_call_edges(
            ws.root(),
            SOURCE,
            1,
            5,
            &crate::QueryOptions::default().with_config(&config),
        )
        .into_option()
        .unwrap();
    assert_eq!(
        edges,
        [LspCallEdge {
            caller_path: SOURCE.into(),
            caller_line: 6,
            caller_symbol: Some("start".into()),
            callee_path: "caller file.py".into(),
            callee_line: 2,
            callee_symbol: "Foo".into()
        }]
    );
    let symbols = pool
        .workspace_symbols(
            ws.root(),
            SOURCE,
            "Fo",
            &crate::QueryOptions::default()
                .with_max_results(1)
                .with_config(&config),
        )
        .into_option()
        .unwrap();
    assert_eq!(symbols.len(), 1);
    let s = &symbols[0];
    assert_eq!(s.path, "caller file.py");
    assert_eq!(s.name, "Foo");
    assert_eq!(s.detail.as_deref(), Some("class"));
    assert_eq!(s.container_name.as_deref(), Some("pkg"));
    assert_eq!(
        (s.kind, s.line, s.character, s.end_line, s.end_character),
        (5, 2, 3, 2, 7)
    );
}

#[test]
fn resolve_exact_unicode_identifiers_outside_comments_and_literals() {
    let ws = Workspace::new();
    let text = concat!(
        "# café\r// café\r\n/* café\n café */ longer_café café2\r",
        "\"\"\"café\ncafé\"\"\" '''café''' 'café' \x60café\x60 \"\\\" café\"\r",
        "🦀 café = $变量\r",
    );
    fs::write(ws.0.join(SOURCE), text).unwrap();
    assert_eq!(
        crate::resolve_symbol(ws.root(), SOURCE, "café"),
        Some((6, 3))
    );
    assert_eq!(
        crate::resolve_symbol(ws.root(), SOURCE, "$变量"),
        Some((6, 10))
    );
    assert_eq!(crate::resolve_symbol(ws.root(), SOURCE, "变量"), None);
    assert_eq!(
        crate::resolve_symbol(ws.root(), "../outside.py", "café"),
        None
    );
}

#[test]
fn diagnostics_keep_known_tags_and_omit_empty_lists() {
    use crate::DiagnosticTag::{Deprecated, Unnecessary};
    let values = serde_json::json!([
        {"message":"unused","range":{"start":{"line":0,"character":0}},"tags":[1,99,2]},
        {"message":"ok","range":{"start":{"line":0,"character":0}}}
    ]);
    let items = crate::protocol::diagnostics(SOURCE, &values).unwrap();
    assert_eq!(items[0].tags, [Unnecessary, Deprecated]);
    let plain = serde_json::to_value(&items[1]).unwrap();
    assert!(plain.get("tags").is_none());
    assert_eq!(
        serde_json::from_value::<crate::DiagnosticItem>(plain).unwrap(),
        items[1]
    );
}
