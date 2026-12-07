# Editors and the language server

`aak inspect-ide --serve` is a language server (LSP 3.17) on stdin and stdout. An
editor starts it, sends each open file as you type, and shows AAK's findings as
diagnostics on the lines they are about, before the file is saved.

Each buffer is checked the way [`aak check-file`](check-file.md) checks a file, through
the same code: the same file kind and scanners, the same project root, the same
`.agent-audit-kit.yml` keys (`rules`, `exclude-rules`, `ignore-paths`, `severity`,
`max-feed-age`, `include-advisory`), and what `aak scan` suppresses there (the
project's waivers and baseline, and the buffer's own `aak-ignore` comments). So the
editor shows exactly the findings `aak check-file` prints for that file, unsaved
edits included. It never
connects to anything: the one scanner that can fetch (`AAK_FETCH_SERVER_CARD_URL`) is
told not to during a check.

## Install the command

The editor needs `agent-audit-kit` on its `PATH`:

```bash
pipx install agent-audit-kit      # or: uv tool install agent-audit-kit
agent-audit-kit inspect-ide --help
```

Or let the editor run a pinned release through uv, with no install:
`uvx agent-audit-kit==<version> inspect-ide --serve`.

## Wire it in by hand

Every client below starts the same command, `agent-audit-kit inspect-ide --serve`,
for the file types it should check. Agent files are JSON, JSONC, Markdown, TOML and
YAML; the server also checks dependency manifests, lockfiles, workflows and source
code, and answers any file it does not read with no diagnostics, so sending it more
than it needs costs nothing.

### Neovim (0.11 and later)

```lua
vim.lsp.config("agent_audit_kit", {
  cmd = { "agent-audit-kit", "inspect-ide", "--serve" },
  filetypes = { "json", "jsonc", "markdown", "toml", "yaml" },
  root_markers = { ".agent-audit-kit.yml", ".git" },
})
vim.lsp.enable("agent_audit_kit")
```

### Helix

In `languages.toml`. A language's `language-servers` list replaces Helix's default
for it, so keep the server you already use and add this one:

```toml
[language-server.agent-audit-kit]
command = "agent-audit-kit"
args = ["inspect-ide", "--serve"]

[[language]]
name = "json"
language-servers = ["vscode-json-language-server", "agent-audit-kit"]

[[language]]
name = "markdown"
language-servers = ["marksman", "agent-audit-kit"]
```

Add a `[[language]]` entry the same way for `toml` and `yaml`.

### Emacs (Eglot)

```elisp
(add-to-list 'eglot-server-programs
             '((json-ts-mode yaml-ts-mode toml-ts-mode markdown-mode)
               . ("agent-audit-kit" "inspect-ide" "--serve")))
```

Eglot runs one server per buffer, so this takes the place of any other server you use
for those modes.

### Sublime Text (LSP package)

In `Preferences > Package Settings > LSP > Settings`:

```json
{
  "clients": {
    "agent-audit-kit": {
      "enabled": true,
      "command": ["agent-audit-kit", "inspect-ide", "--serve"],
      "selector": "source.json | source.yaml | source.toml | text.html.markdown"
    }
  }
}
```

### Claude Code

A Claude Code plugin declares language servers in `.lsp.json`, by file extension. This
map sends the agent files only; code and manifest files keep the language servers you
already run for them:

```json
{
  "agent-audit-kit": {
    "command": "agent-audit-kit",
    "args": ["inspect-ide", "--serve"],
    "extensionToLanguage": {
      ".code-workspace": "jsonc",
      ".hook": "plaintext",
      ".json": "json",
      ".jsonc": "jsonc",
      ".md": "markdown",
      ".mdc": "markdown",
      ".toml": "toml",
      ".yaml": "yaml",
      ".yml": "yaml"
    }
  }
}
```

A map by extension cannot name a file with none, so `.cursorrules`, `.windsurfrules`
and the like are not sent from Claude Code.

## The VS Code and Zed extensions

Both extensions start this server and decide which files to send it before the server
sees them, so their lists are generated from the table of files AAK reads
(`make editor-surfaces`): `vscode-extension/src/surfaces.generated.ts` holds the globs
of the VS Code document selector, and the `languages` line of
`editors/zed/extension.toml` the Zed language names. Each extension's version is
AAK's, and each release moves them together.

### VS Code, Cursor and other VS Code-based editors

The extension in `vscode-extension/` sends every open file a glob matches, unsaved
edits included, and the findings appear in the Problems panel. It starts the server
with the first of these that works:

1. the `agent-audit-kit.languageServer.command` setting, a list such as
   `["/opt/aak/bin/agent-audit-kit", "inspect-ide", "--serve"]`;
2. `agent-audit-kit inspect-ide --serve`, when the `agent-audit-kit` on your `PATH`
   is the extension's version;
3. `uvx agent-audit-kit==<extension version> inspect-ide --serve`, when uv is
   installed. uv downloads that release from PyPI the first time, the one network
   use; set the command yourself to avoid it;
4. the `agent-audit-kit` on your `PATH` at another version, which the AgentAuditKit
   output log notes.

With none of them, a warning says how to install the CLI. The command setting is
read from user settings only, never from a workspace's `.vscode/settings.json`, so a
cloned repository cannot choose the program the editor runs.

| Setting | Default | What it does |
|---|---|---|
| `agent-audit-kit.languageServer.enabled` | `true` | Check open files as you type. |
| `agent-audit-kit.languageServer.command` | `[]` | The server command, as above. |
| `agent-audit-kit.enable` | `true` | `false` turns off the server and the workspace scan. |
| `agent-audit-kit.autoScanOnSave` | `false` | Also run `aak scan` on the workspace folder when a JSON or YAML file is saved. |
| `agent-audit-kit.severity` | `low` | The workspace scan's floor. The server reads `severity` from `.agent-audit-kit.yml`. |

The command **AgentAuditKit: Scan workspace for MCP and agent security issues** runs
`aak scan` on the first workspace folder, which adds the rules that compare files
across the project, and says when it is done how many findings it reported, or why it
did not finish; **Load SARIF report as diagnostics** shows a SARIF file's
results; **Restart the language server** picks the command again, after you install
the CLI for example. With the server on, the extension no longer scans the workspace
when it starts, and a scan finding the server already shows on a file (the same rule
on the same line) is listed once, under the server; the finished message says how many
those were. A file opened later loses its duplicates as the server checks it. A finding
you fix in the buffer stays hidden; once the fix is saved it is gone for good, and if
you close the file without saving it shows again, since it is still on disk. A finding
a saved edit moves to another line shows at its new line once the file closes.

Until the extension is listed on the Visual Studio Marketplace and Open VSX, build it
with `npm install && npx @vscode/vsce package` in `vscode-extension/` and install the
`.vsix` with **Extensions: Install from VSIX...**.

### Zed

The extension in `editors/zed/` (id `agent-audit-kit-lsp`, Rust built to WebAssembly)
starts the `agent-audit-kit` on the project's `PATH`, else
`uvx agent-audit-kit==<extension version>`. Zed attaches a server by language, so a
file whose type Zed does not know (a `.mdc` rule, a `.cursorrules` file) is not sent
from Zed. Until it is listed in Zed's extension registry, install it with
**Extensions > Install Dev Extension** on `editors/zed/` (Zed builds it, which needs
Rust installed through rustup).

## What the editor shows

Each finding is one diagnostic on its line, from column 0 to the end of the line:

| Field | Value |
|---|---|
| `code` | The rule id, such as `AAK-MCP-001` |
| `codeDescription.href` | The rule's page on this site |
| `severity` | Error for CRITICAL and HIGH, Warning for MEDIUM, Information for LOW and INFO (never Hint, which VS Code leaves out of the Problems panel) |
| `message` | `[RULE-ID] SEVERITY: title: evidence`, the evidence with credential values masked |
| `source` | `AgentAuditKit` |
| `data.severity` | AAK's own severity, which tells CRITICAL from HIGH |

INFO findings are below the default floor, as in `aak check-file`; set `severity: info`
in `.agent-audit-kit.yml` to see them. The findings of
[advisory-tier rules](cli.md#advisory-findings), such as AAK-MCP-ATTEST-001 on each MCP
server entry, are left out as every report leaves them out. A diagnostic list has
nowhere to say how many were left out, so the editor does not say it:
`aak check-file PATH` prints the count, and `include-advisory: true` in
`.agent-audit-kit.yml` shows them in the editor too. The VS Code extension's workspace scan and SARIF
import write the same message, code link and source.

## How it checks

- **When.** A file is checked when it is opened, then once your edits pause for
  0.3 seconds, with the newest text. Edits that arrive while a check runs are
  checked next, and the result for the replaced text is dropped, never shown. Saving a
  file checks it as saved, and then every other open file, whose context it may be
  (a settings file is judged against the project's MCP servers).
- **Where.** The project root is found from the file, as `aak check-file` finds it: the
  nearest directory above it holding `.agent-audit-kit.yml`, else `.git`, else the one
  above a client path such as `.claude/`. It is not taken from the folder the editor
  opened: in a folder with neither file above it, `services/agent/.claude/settings.json`
  is judged with `services/agent` as its root.
- **Closing** a file clears its diagnostics.

## Limits

- A message from the editor is read up to 8 MiB. A larger one is skipped with an
  error in the server's log, and the file keeps its last diagnostics.
- A buffer is checked up to 2,000,000 bytes, the most `aak check-file --stdin` takes.
  A larger one gets no diagnostics and one warning.
- A one-file check does not run the rules that compare files across the project, and
  runs a few on the file alone; [Check one file](check-file.md) lists them. `aak scan`
  runs them all.
- The server takes the whole text on each change (full sync), pushes diagnostics
  (it does not offer the pull model), and offers no quick fixes: `aak fix` applies
  fixes from the command line.
- Checks run one at a time, so a slow check (a large source file) delays the next.
