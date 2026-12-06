# AgentAuditKit for VS Code

Shows AgentAuditKit's security findings on the files that steer an AI coding agent
(MCP server configs, agent settings, hooks, skills, rule and instruction files) as
diagnostics in the Problems panel, as you type, before the file is saved.

The extension is a client of AgentAuditKit's language server,
`agent-audit-kit inspect-ide --serve`. Each open file is checked the way
`aak check-file` checks it, with your project's `.agent-audit-kit.yml`, waivers and
baseline. Every diagnostic carries the rule id, its severity and a link to the rule's
page.

## Requirements

The AgentAuditKit CLI, on your `PATH`:

```bash
pipx install agent-audit-kit      # or: uv tool install agent-audit-kit
agent-audit-kit --version
```

If the CLI on your `PATH` is another version than this extension, or missing, and
[uv](https://docs.astral.sh/uv/) is installed, the extension runs
`uvx agent-audit-kit==<this extension's version>` instead. uv downloads that release
from PyPI the first time; nothing else the extension does uses the network. Set
`agent-audit-kit.languageServer.command` to choose the command yourself.

## Settings

| Setting | Default | What it does |
|---|---|---|
| `agent-audit-kit.languageServer.enabled` | `true` | Check open files as you type. |
| `agent-audit-kit.languageServer.command` | `[]` | The command that starts the server, as a list, for example `["/opt/aak/bin/agent-audit-kit", "inspect-ide", "--serve"]`. User settings only: a workspace cannot set it. |
| `agent-audit-kit.enable` | `true` | `false` turns off the server and the workspace scan. |
| `agent-audit-kit.autoScanOnSave` | `false` | Also scan the workspace folder when a JSON, JSONC or YAML file is saved. |
| `agent-audit-kit.severity` | `low` | The lowest severity the workspace scan reports. The server reads `severity` from `.agent-audit-kit.yml`. |

## Commands

Open the Command Palette and type AgentAuditKit:

- **Scan workspace for MCP and agent security issues** runs `agent-audit-kit scan` on the
  first workspace folder, which adds the rules that compare files across the project.
  It shows its progress, then how many findings it reported, with a button that opens
  the Problems panel, or why it did not finish, with a button that opens the log. A
  finding the language server already shows on a file is listed once, and the message
  says how many those were.
- **Load SARIF report as diagnostics** shows the results of a SARIF file, such as the
  one the GitHub Action writes, the way the scan shows its own.
- **Restart the language server** picks the server command again, for example after
  you install the CLI.
- **Show output log** opens the AgentAuditKit log, which says which command started
  the server and why.

## Build from source

```bash
cd vscode-extension
npm install
npm test                      # type-checks, compiles and runs the unit tests
npx @vscode/vsce package      # writes agent-audit-kit-<version>.vsix
```

Install the `.vsix` with **Extensions: Install from VSIX...**, or press `F5` in this
folder to start an Extension Development Host.

More: [Editors and the language server](https://sattyamjjain.github.io/agent-audit-kit/docs/editors/).
