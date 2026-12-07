# Quickstart: GitHub Copilot

Scan what GitHub Copilot loads from a project (in VS Code, the Copilot CLI and the
coding agent), then put AAK inside Copilot.

## Scan the project

From the project root:

```bash
aak scan .
```

A CRITICAL finding fails the run (exit 1). `aak rule show <ID>` explains any finding
offline, and the [tutorial](../tutorials/first-scan.md) walks through one from report
to fix.

## What AAK reads

Rows marked legacy are files older versions load, kept because existing projects
still carry them.

<!-- quickstart-files client=vscode-copilot -->
| File | What it holds |
|---|---|
| `.vscode/mcp.json` | MCP servers (VS Code) |
| `.github/mcp.json` | MCP servers |
| `.vscode/settings.json` | settings, and MCP servers (legacy) |
| `*.code-workspace` | settings, and MCP servers (legacy) |
| `.github/copilot/settings.json` | settings and hooks |
| `.github/copilot/settings.local.json` | settings and hooks |
| `.github/hooks/*.json` | hooks |
| `.github/copilot-instructions.md` | instructions |
| `.github/instructions/**/*.instructions.md` | instructions |
| `.github/prompts/*.prompt.md` | prompt files |
| `.github/agents/*.md` | custom agents |
| `.github/chatmodes/*.chatmode.md` | chat modes (legacy) |
| `.vscode/tasks.json` | IDE tasks |
| `.vscode/launch.json` | IDE launch configurations |
| `**/.vscode/extensions.json` | recommended extensions |
<!-- /quickstart-files -->

Files several clients share are read too: `AGENTS.md`, every `SKILL.md`, and any
`*mcp*.json`. Your own VS Code `mcp.json` and `settings.json`, the Copilot CLI's
files under `$COPILOT_HOME`, and your installed extensions are read with
`aak scan . --include-user-config`; `aak scan --machine` adds the machine-wide policy
files ([Discover and scan this machine](../discover.md)). The
[client table](../coverage/clients.md#vs-code-copilot) lists every path.

## Put AAK into the project

```bash
aak integrate copilot --dry-run   # print the diffs, write nothing
aak integrate copilot             # write them
```

By default this adds AAK's MCP server to `.vscode/mcp.json`, pinned to one release.
Copilot's hook input has not been captured from a real client yet, so the
config-gate hooks in `.github/hooks/agent-audit-kit.json` are written only with
`--experimental-hooks`. `--with mcp,skills,instructions,agent` adds the skills under
`.github/skills/`, a one-line pointer in `.github/copilot-instructions.md` and the
`aak-auditor` agent. [Put AAK into a project](../integrate.md) has the details, and
`--uninstall` takes it all out.

## Inside Copilot

- [The MCP server](../mcp-server.md#install): `aak mcp serve`, so the agent can check
  a config, a hook, a skill or a package before it adds one.
- [Editors and the language server](../editors.md): findings as you type in VS Code.
- [Agent Skills](../agent-skills.md) that run a pinned release offline.
- [Config-gate hooks](../config-gate.md), with the caveat above.
- [The agent plugin](../agent-plugin.md#install) installs them together:
  `copilot plugin install sattyamjjain/agent-audit-kit-plugin` for the Copilot CLI,
  or Chat: Install Plugin from Source in VS Code.
