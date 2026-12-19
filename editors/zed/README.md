# AgentAuditKit for Zed

Shows AgentAuditKit's findings on MCP configs, agent instruction files, hooks,
skills and settings as diagnostics in Zed, as you type, before the file is saved.

The extension starts AgentAuditKit's language server, `agent-audit-kit inspect-ide
--serve`, which checks each open file the way `aak check-file` checks it, unsaved
edits included. The server makes no network connection; only the uvx route below
downloads anything, once.

## Install

1. Install AgentAuditKit so `agent-audit-kit` is on your `PATH`:

   ```bash
   pipx install agent-audit-kit      # or: uv tool install agent-audit-kit
   ```

   Without it, the extension runs `uvx agent-audit-kit==<its version>`, which needs
   [uv](https://docs.astral.sh/uv/) and downloads that release from PyPI the first
   time.

2. Install the extension as a dev extension. It is not in Zed's extension
   registry yet, so a search on the Extensions page finds nothing. On that page,
   click Install Dev Extension (or run `zed: install dev extension`) and pick this
   directory (`editors/zed/`); Zed builds it, which needs Rust installed through
   rustup.

## Which files

Zed starts a language server per language, so the extension lists the languages of
the files AAK reads: JSON, JSONC, Markdown, TOML and YAML for agent files, plus the
languages of the source files and lockfiles AAK checks. The list in
`extension.toml` is generated from the table of files AAK reads
(`make editor-surfaces`). A file whose type Zed does not know, such as a `.mdc` rule
or a `.cursorrules` file, is not sent. The server answers any file it does not read
with no diagnostics.

## Build

```bash
rustup target add wasm32-wasip2
cargo build --release --target wasm32-wasip2
```

The extension's version is AgentAuditKit's: each release moves `extension.toml`,
`Cargo.toml` and `Cargo.lock` together (`scripts/sync_repo_metadata.py --write`).

See also [Editors and the language server](../../docs/editors.md) and the VS Code
extension in `vscode-extension/`.
