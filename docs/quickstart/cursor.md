# Quickstart: Cursor

Scan what Cursor loads from a project, then put AAK into Cursor's MCP config and
editor.

## Scan the project

From the project root:

```bash
aak scan .
```

A CRITICAL finding fails the run (exit 1). `aak rule show <ID>` explains any finding
offline, and the [tutorial](../tutorials/first-scan.md) walks through one from report
to fix.

## What AAK reads

AAK treats Cursor and Grok Build as one client (`aak integrate grok-build` is
`aak integrate cursor`), so the table holds Grok Build's `.grok/` folders too. Rows
marked legacy are files older Cursor versions load.

<!-- quickstart-files client=cursor -->
| File | What it holds |
|---|---|
| `.cursor/mcp.json` | MCP servers |
| `.cursor/settings.json` | settings |
| `.cursor/environment.json` | settings |
| `.cursor/permissions.json` | settings |
| `.cursor/hooks.json` | hooks |
| `.cursor/rules/**/*.mdc` | rules |
| `.cursor/rules/*.md` | rules |
| `.cursor/commands/*.md` | commands |
| `.cursor/agents/*.md` | subagents |
| `.grok/rules/*.md` | rules (Grok Build) |
| `.grok/agents/*.md` | subagents (Grok Build) |
| `.cursorrules` | rules (legacy) |
| `.cursor/cli.json` | the legacy Cursor CLI's permissions |
<!-- /quickstart-files -->

Files several clients share are read too: `AGENTS.md`, every `SKILL.md`, and any
`*mcp*.json`. Your own `~/.cursor/mcp.json`, `permissions.json` and `hooks.json`, and
the extensions installed under `~/.cursor/extensions`, are read with
`aak scan . --include-user-config`; `aak scan --machine` adds the machine-wide hook
file ([Discover and scan this machine](../discover.md)). The
[client table](../coverage/clients.md#cursor) lists every path.

## Put AAK into the project

```bash
aak integrate cursor --dry-run    # print the diffs, write nothing
aak integrate cursor              # write them
```

By default this adds AAK's MCP server to `.cursor/mcp.json`, pinned to one release.
Cursor's hook input has not been captured from a real client yet, so the config-gate
hooks in `.cursor/hooks.json` are written only with `--experimental-hooks`.
`--with mcp,skills,instructions` adds the skills under `.agents/skills/` and a rule
file, `.cursor/rules/agent-audit-kit.mdc`. [Put AAK into a project](../integrate.md)
has the details, and `--uninstall` takes it all out.

## Inside Cursor

- [The MCP server](../mcp-server.md#install): `aak mcp serve`, so the agent can check
  a config, a hook, a skill or a package before it adds one.
- [Editors and the language server](../editors.md#vs-code-cursor-and-other-vs-code-based-editors):
  findings on the lines they are about, as you type, before a file is saved.
- [Config-gate hooks](../config-gate.md), with the caveat above.
- [Agent Skills](../agent-skills.md) that run a pinned release offline.
