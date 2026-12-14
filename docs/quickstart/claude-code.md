# Quickstart: Claude Code

Scan what Claude Code loads from a project, then put AAK inside Claude Code so it
checks a config before the agent writes it.

## Scan the project

From the project root:

```bash
aak scan .
```

A CRITICAL finding fails the run (exit 1). `aak rule show <ID>` explains any finding
offline. If you have not scanned before, the [tutorial](../tutorials/first-scan.md)
walks through one finding from report to fix.

## What AAK reads

These are the project files Claude Code loads that a scan reads. Claude Code loads
`.mcp.json` and the settings files only once you trust the folder; AAK reads them
either way, since that is where a hostile repository puts them.

<!-- quickstart-files client=claude-code -->
| File | What it holds |
|---|---|
| `.mcp.json` | MCP servers |
| `.claude/settings.json` | settings and hooks |
| `.claude/settings.local.json` | settings and hooks |
| `CLAUDE.md` | instructions |
| `.claude/CLAUDE.md` | instructions |
| `CLAUDE.local.md` | instructions |
| `.claude/rules/**/*.md` | instructions |
| `.claude/output-styles/*.md` | instructions |
| `.claude/agents/**/*.md` | subagents |
| `.claude/commands/**/*.md` | commands |
| `.claude/routines/**/*.json` | commands |
| `.claude/routines/**/*.yml` | commands |
| `.claude/routines/**/*.yaml` | commands |
| `.claude/hooks/**/*` | hook scripts |
| `**/hooks/hooks.json` | a plugin's hooks |
| `**/.lsp.json` | the commands a plugin's language servers start |
| `**/monitors/monitors.json` | the commands a plugin's monitors start |
| `.claude/skills/*/SKILL.md` | skills |
| `.claude-plugin/plugin.json` | a plugin's manifest: its `lspServers` and monitors |
| `.claude-plugin/marketplace.json` | plugin marketplace |
<!-- /quickstart-files -->

Files several clients share are read too: `AGENTS.md`, every `SKILL.md`, and any
`*mcp*.json`. Your own files (`~/.claude.json`, `~/.claude/settings.json`) are read
with `aak scan . --include-user-config`, and `aak scan --machine` reads every client
on the machine ([Discover and scan this machine](../discover.md)). The
[client table](../coverage/clients.md#claude-code) lists every path, with the
scanners that read it.

## Put AAK into the project

```bash
aak integrate claude --dry-run    # print the diffs, write nothing
aak integrate claude              # write them
```

This adds AAK's MCP server to `.mcp.json` and the config-gate hooks to
`.claude/settings.json`, merged with what is there and pinned to one release. Commit
both files and every teammate gets the same checks.
`--with mcp,hooks,skills,instructions,agent` also writes the skills, a one-line
pointer in `CLAUDE.md` and the `aak-auditor` agent; `aak integrate claude --uninstall`
takes out everything it wrote. [Put AAK into a
project](../integrate.md) has the details.

## Inside Claude Code

- [Config-gate hooks](../config-gate.md): before Claude Code writes an MCP config,
  a hook, a skill or a settings file, `aak hook` checks the new content and denies
  the write on a CRITICAL or HIGH finding. Claude Code is the host whose hook input
  has been captured from a real client.
- [The MCP server](../mcp-server.md): `aak mcp serve` gives the agent tools to check
  a config, a hook, a skill or a package before it adds one. Offline and read-only.
- [Agent Skills](../agent-skills.md): three skills that run a pinned release and
  read its compact output.
- [The agent plugin](../agent-plugin.md) brings all of the above in one install:
  `/plugin marketplace add sattyamjjain/agent-audit-kit-plugin`, then
  `/plugin install agent-audit-kit@agent-audit-kit`.
