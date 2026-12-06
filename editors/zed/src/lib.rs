//! Starts AgentAuditKit's language server, `agent-audit-kit inspect-ide --serve`,
//! for the files of the languages `extension.toml` lists. The server checks each
//! open buffer as `aak check-file` checks the file and publishes the findings.
//!
//! The command is the `agent-audit-kit` on the worktree's PATH, else
//! `uvx agent-audit-kit==<this extension's version>`, the matching release, which
//! uv downloads from PyPI the first time.

use zed_extension_api::{self as zed, LanguageServerId, Result};

/// The arguments that make `agent-audit-kit` a language server on stdin and stdout.
const SERVER_ARGS: [&str; 2] = ["inspect-ide", "--serve"];

struct AgentAuditKit;

impl zed::Extension for AgentAuditKit {
    fn new() -> Self {
        AgentAuditKit
    }

    fn language_server_command(
        &mut self,
        _language_server_id: &LanguageServerId,
        worktree: &zed::Worktree,
    ) -> Result<zed::Command> {
        let env = worktree.shell_env();
        let args = |first: &[String]| -> Vec<String> {
            first
                .iter()
                .cloned()
                .chain(SERVER_ARGS.iter().map(|arg| arg.to_string()))
                .collect()
        };
        if let Some(command) = worktree.which("agent-audit-kit") {
            return Ok(zed::Command {
                command,
                args: args(&[]),
                env,
            });
        }
        if let Some(command) = worktree.which("uvx") {
            let release = format!("agent-audit-kit=={}", env!("CARGO_PKG_VERSION"));
            return Ok(zed::Command {
                command,
                args: args(&[release]),
                env,
            });
        }
        Err(format!(
            "agent-audit-kit is not on PATH and uv is not installed. Install it with \
             `pipx install agent-audit-kit` or `uv tool install agent-audit-kit`, or install uv \
             so the extension can run `uvx agent-audit-kit=={}`.",
            env!("CARGO_PKG_VERSION")
        ))
    }
}

zed::register_extension!(AgentAuditKit);
