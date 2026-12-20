//! Host policy for launching language servers.
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::LspError;

/// Immutable identity and trust decision for one launch.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SpawnContext<'a> {
    /// Language server workspace.
    pub root: &'a Path,
    /// Boundary excluded from executable and environment discovery.
    pub security_root: &'a Path,
    /// Catalog server ID.
    pub server_id: &'a str,
    /// Initial document language.
    pub language_id: &'a str,
    /// Whether the host explicitly trusts this workspace.
    pub trusted: bool,
}

/// Command after environment filtering. The library retains ownership of stdio.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CommandSpec {
    /// Executable or wrapper.
    pub program: OsString,
    /// Arguments excluding the executable.
    pub args: Vec<OsString>,
    /// Complete child environment, not additions to the parent environment.
    pub env: Vec<(OsString, OsString)>,
    /// Child working directory.
    pub current_dir: PathBuf,
}

/// Trusted host callback run after policy checks, before process creation.
/// A wrapper must preserve stdio. On Linux the child cannot gain privileges,
/// so a wrapper requiring setuid elevation will not work.
pub trait SpawnHook: Send + Sync {
    /// Modify the launch or return an error to veto it.
    fn wrap(&self, ctx: &SpawnContext<'_>, cmd: &mut CommandSpec) -> Result<(), LspError>;
}

impl<F> SpawnHook for F
where
    F: Fn(&SpawnContext<'_>, &mut CommandSpec) -> Result<(), LspError> + Send + Sync,
{
    fn wrap(&self, ctx: &SpawnContext<'_>, cmd: &mut CommandSpec) -> Result<(), LspError> {
        self(ctx, cmd)
    }
}

impl CommandSpec {
    pub(crate) fn into_command(self) -> Result<Command, LspError> {
        let nul = |s: &OsString| s.as_encoded_bytes().contains(&0);
        if self.program.is_empty()
            || nul(&self.program)
            || self.args.iter().any(nul)
            || self.current_dir.as_os_str().as_encoded_bytes().contains(&0)
            || self.env.iter().any(|(key, value)| {
                key.is_empty() || key.as_encoded_bytes().contains(&b'=') || nul(key) || nul(value)
            })
        {
            return Err(LspError::invalid(
                "invalid server program, arguments or environment",
            ));
        }
        let mut cmd = Command::new(self.program);
        cmd.args(self.args)
            .current_dir(self.current_dir)
            .env_clear()
            .envs(self.env);
        Ok(cmd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command() -> CommandSpec {
        CommandSpec {
            program: "server".into(),
            args: vec![],
            env: vec![],
            current_dir: ".".into(),
        }
    }

    #[test]
    fn rejects_empty_program_and_nuls_in_every_command_channel() {
        for program in ["", "a\0b"] {
            assert!(
                CommandSpec {
                    program: program.into(),
                    ..command()
                }
                .into_command()
                .is_err()
            );
        }
        assert!(
            CommandSpec {
                args: vec!["a\0b".into()],
                ..command()
            }
            .into_command()
            .is_err()
        );
        for (k, v) in [("A\0", "B"), ("A", "B\0")] {
            assert!(
                CommandSpec {
                    env: vec![(k.into(), v.into())],
                    ..command()
                }
                .into_command()
                .is_err()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn child_inherits_only_explicit_environment() {
        let mut cmd = command();
        cmd.program = "/usr/bin/env".into();
        cmd.env.push(("ALLOWED".into(), "yes".into()));
        let output = cmd.into_command().unwrap().output().unwrap();
        assert_eq!(output.stdout, b"ALLOWED=yes\n");
    }
}
