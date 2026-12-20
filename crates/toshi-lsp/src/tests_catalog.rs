//! Server launch policies for untrusted projects.
use crate::detect::language;
use crate::hardening::{checked_options, options_with_discovery, scrubbed_env_for_spec};
use crate::tests_reliability::Fixture;
use crate::trust::workspace_root;
use crate::{LspConfig, ServerSpec, parse_server_overrides};
use serde_json::json;
use std::fs;

#[cfg(unix)]
#[test]
fn discovery_uses_explicit_launch_arguments_in_preference_order() {
    use crate::detect::resolve_builtin;
    use std::os::unix::fs::PermissionsExt;
    let bin = Fixture::new();
    let cases: &[(&str, &str, &[&str])] = &[
        ("tsx", "tsgo", &["--lsp", "--stdio"]),
        ("tsx", "vtsls", &["--stdio"]),
        ("tsx", "typescript-language-server", &["--stdio"]),
        ("py", "ty", &["server"]),
        ("py", "pyrefly", &["lsp"]),
        ("py", "basedpyright-langserver", &["--stdio"]),
        ("py", "pyright-langserver", &["--stdio"]),
        (
            "cpp",
            "clangd",
            &[
                "--background-index",
                "--header-insertion=never",
                "--pch-storage=memory",
            ],
        ),
    ];
    for (_, binary, _) in cases {
        let path = bin.0.join(binary);
        fs::write(&path, "").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for &(ext, binary, args) in cases {
        let spec = resolve_builtin(None, ext, bin.0.as_os_str()).unwrap();
        assert_eq!(spec.id, binary);
        assert_eq!(spec.args, args);
        assert_eq!(spec.language_id, language(ext));
        fs::remove_file(bin.0.join(binary)).unwrap();
    }
}

fn server(name: &str) -> ServerSpec {
    parse_server_overrides(&json!({"py":{"command":name}}).to_string()).remove(0)
}

#[test]
fn language_families_use_their_own_workspace_markers() {
    let dir = Fixture::new();
    let sub = dir.0.join("sub");
    fs::create_dir(&sub).unwrap();
    for (marker, lang) in [
        ("ty.toml", "python"),
        ("pyrefly.toml", "python"),
        ("compile_commands.json", "cpp"),
        ("compile_commands.json", "c"),
    ] {
        fs::write(sub.join(marker), "").unwrap();
        for family in [lang, "unknown"] {
            assert_eq!(workspace_root(&dir.0, &sub.join("file"), family), sub);
        }
        fs::remove_file(sub.join(marker)).unwrap();
    }
    for ext in ["c", "h"] {
        assert_eq!(language(ext), "c");
    }
    for ext in ["cpp", "cc", "cxx", "hh", "hpp"] {
        assert_eq!(language(ext), "cpp");
    }
}

#[test]
fn clangd_query_drivers_are_rejected_at_config_and_spawn() {
    let dir = Fixture::new();
    for flag in ["--query-driver", "--query-driver=*", "-query-driver=*"] {
        let config = json!({"cpp":{"command":"clangd","args":[flag]}});
        assert!(parse_server_overrides(&config.to_string()).is_empty());
        let cfg: LspConfig = serde_json::from_value(json!({"servers":config})).unwrap();
        assert!(cfg.validate().is_err());
        let mut spec = server("clangd");
        spec.args.push(flag.into());
        for trusted in [false, true] {
            assert!(checked_options(&dir.0, &dir.0, &spec, trusted).is_err());
        }
    }
}

#[test]
fn project_settings_cannot_enable_untrusted_tools() {
    let dir = Fixture::new();
    let root = &dir.0;
    let check = |spec: &ServerSpec, trusted| checked_options(root, root, spec, trusted);
    assert!(check(&server("pyrefly"), false).is_err());
    assert!(check(&server("pyrefly"), true).is_ok());
    for (id, key, val) in [("ty", "TY_UV", "off"), ("gopls", "GOMEMLIMIT", "2GiB")] {
        let env = scrubbed_env_for_spec(root, &server(id), false, [(key.into(), "bad".into())]);
        assert!(env.iter().any(|(k, v)| k == key && v == val));
        assert!(env.iter().all(|(k, v)| k != key || v == val));
    }
    assert!(check(&server("gopls"), false).unwrap().unwrap()["directoryFilters"].is_array());
    let mut ra = server("rust-analyzer");
    ra.initialization_options =
        Some(json!({"cargo":{"targetDir":true},"cachePriming":{"enable":true}}));
    for trusted in [false, true] {
        let opts = check(&ra, trusted).unwrap().unwrap();
        assert_eq!(opts["cachePriming"]["enable"], false);
        assert_eq!(
            opts["cargo"].get("targetDir"),
            trusted.then_some(&json!(true))
        );
    }
    let mut ts = server("vtsls");
    ts.initialization_options = Some(json!({"plugins":["local"]}));
    assert!(options_with_discovery(root, &ts, false, || None).is_err());
    let tools = Fixture::new();
    let tsserver = tools.0.join("tsserver.js");
    fs::write(&tsserver, "").unwrap();
    let opts = options_with_discovery(root, &ts, false, || Some(tsserver.clone()))
        .unwrap()
        .unwrap();
    assert_eq!(opts["plugins"], json!([]));
    assert_eq!(opts["tsserver"]["path"], json!(tsserver));
    assert_eq!(opts["disableAutomaticTypingAcquisition"], true);
}
