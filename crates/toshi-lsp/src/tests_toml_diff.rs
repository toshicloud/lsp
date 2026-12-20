//! The lightweight policy scanner may be stricter than TOML but must not
//! accept a project that the full parser resolves to a local Python setting.
use crate::tests_reliability::Fixture;
use crate::trust::safe_pyproject;

#[test]
fn local_python_settings_never_pass_the_project_scanner() {
    let dir = Fixture::new();
    let root = &dir.0;
    for section in ["pyright", "basedpyright"] {
        assert!(safe_pyproject(
            root,
            root,
            &format!("[tool.{section}]\nstrict = true")
        ));
        for key in ["pythonPath", "venvPath", "venv", "extends"] {
            let inputs = [
                format!("[tool.{section}]\n{key}='local'"),
                format!("[ 'tool' . \"{section}\" ] # comment\r\n'{key}' = 'local'"),
                format!("[tool]\n{section} = {{note='a,b', {key}='local'}}"),
                format!("tool.{section}.{key}='local'"),
                format!("tool = {{ {section} = {{ {key}='local' }} }}"),
                format!("[\"\\u0074ool\".{section}]\n{key}='local'"),
                format!(
                    "[tool.{section}]\n\"\\u{:04x}{}\"='local'",
                    key.as_bytes()[0],
                    &key[1..]
                ),
                format!("[tool.{section}]\nnote='''\n[other]\n'''\n{key}='local'"),
                format!("[tool.{section}]\n{key}=\"\"\"local\"\"\""),
                format!("\u{feff}[tool.{section}]\n{key}='local'"),
                format!("tool.{section} = {{\n {key}='local',\n}}"),
            ];
            for input in inputs {
                let parsed: toml::Table = toml::from_str(&input).unwrap();
                assert_eq!(parsed["tool"][section][key].as_str(), Some("local"));
                assert!(!safe_pyproject(root, root, &input), "{input:?}");
            }
        }
    }
}
