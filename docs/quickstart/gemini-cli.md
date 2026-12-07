# Quickstart: Gemini CLI

Scan what Gemini CLI loads from a project, then put AAK inside Gemini CLI.

## Scan the project

From the project root:

```bash
aak scan .
```

A CRITICAL finding fails the run (exit 1). `aak rule show <ID>` explains any finding
offline, and the [tutorial](../tutorials/first-scan.md) walks through one from report
to fix.

## What AAK reads

Gemini CLI ignores a project's `.gemini/settings.json` in a folder you have not
trusted. AAK reads it either way.

<!-- quickstart-files client=gemini-cli -->
| File | What it holds |
|---|---|
| `.gemini/settings.json` | settings, MCP servers and hooks |
| `GEMINI.md` | instructions |
| `.gemini/**/*.md` | instructions |
| `.gemini/commands/**/*.toml` | custom commands |
| `.gemini/agents/*.md` | subagents |
| `**/gemini-extension.json` | an extension's manifest and MCP servers |
| `**/hooks/hooks.json` | an extension's or a plugin's hooks |
<!-- /quickstart-files -->

Files several clients share are read too: `AGENTS.md`, every `SKILL.md`, and any
`*mcp*.json`. Your own `~/.gemini/settings.json` and installed extensions are read
with `aak scan . --include-user-config` ([Discover and scan this
machine](../discover.md)). The [client table](../coverage/clients.md#gemini-cli-superseded)
lists every path.

## Put AAK into the project

```bash
aak integrate gemini --dry-run    # print the diffs, write nothing
aak integrate gemini              # write them
```

By default this adds AAK's MCP server to `.gemini/settings.json`, pinned to one
release. Gemini CLI's hook input has not been captured from a real client yet, so the
config-gate hooks are written into the same file only with `--experimental-hooks`.
`--with mcp,skills,instructions` adds the skills under `.agents/skills/` and a
one-line pointer in `GEMINI.md`. [Put AAK into a project](../integrate.md) has the
details, and `--uninstall` takes it all out.

## Inside Gemini CLI

- [The MCP server](../mcp-server.md#install): `aak mcp serve`, so the agent can check
  a config, a hook, a skill or a package before it adds one.
- [Agent Skills](../agent-skills.md) that run a pinned release offline.
- [Config-gate hooks](../config-gate.md), with the caveat above.
- [The agent plugin](../agent-plugin.md#install) installs the skills and the MCP
  server as an extension:
  `gemini extensions install https://github.com/sattyamjjain/agent-audit-kit-plugin`.
  It carries no hooks for Gemini CLI ([what each host gets](../agent-plugin.md#what-each-host-gets)),
  so add those with `aak integrate gemini --with hooks --experimental-hooks`.
