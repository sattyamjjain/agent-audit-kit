# Quickstart: Kiro

Scan what Kiro loads from a project, then put AAK into Kiro.

## Scan the project

From the project root:

```bash
aak scan .
```

A CRITICAL finding fails the run (exit 1). `aak rule show <ID>` explains any finding
offline, and the [tutorial](../tutorials/first-scan.md) walks through one from report
to fix.

## What AAK reads

Kiro loads a workspace agent (`.kiro/agents/*.json`) and a server's `autoApprove`
only once the workspace is trusted; AAK reads them either way. Rows marked legacy
are files older Kiro versions load, kept because existing projects still carry
them.

<!-- quickstart-files client=kiro -->
| File | What it holds |
|---|---|
| `.kiro/settings/mcp.json` | MCP servers, and each server's `autoApprove` |
| `.kiro/steering/**/*.md` | steering files (instructions) |
| `.kiro/hooks/*.json` | hooks |
| `.kiro/hooks/*.kiro.hook` | hooks (legacy) |
| `.kiro/prompts/*.md` | prompts |
| `.kiro/agents/*.json` | workspace agents: `allowedTools`, `toolsSettings` and `permissions` |
<!-- /quickstart-files -->

Files several clients share are read too: `AGENTS.md`, every `SKILL.md`, and any
`*mcp*.json`. Your own `~/.kiro/settings/mcp.json` and `~/.kiro/hooks/*.json` are read
with `aak scan . --include-user-config` ([Discover and scan this
machine](../discover.md)). The [client table](../coverage/clients.md#kiro) lists every
path.

## Put AAK into the project

```bash
aak integrate kiro --dry-run    # print the diffs, write nothing
aak integrate kiro              # write them
```

By default this adds AAK's MCP server to `.kiro/settings/mcp.json`, pinned to one
release. Kiro's hook input has not been captured from a real client yet, so the
config-gate hooks in `.kiro/hooks/agent-audit-kit.json` are written only with
`--experimental-hooks`. `--with mcp,skills,instructions` adds the skills under
`.kiro/skills/` and a steering file, `.kiro/steering/agent-audit-kit.md`.
[Put AAK into a project](../integrate.md) has the details, and `--uninstall` takes it
all out.

## Inside Kiro

- [The MCP server](../mcp-server.md#install): `aak mcp serve`, so the agent can check
  a config, a hook, a skill or a package before it adds one.
- [Agent Skills](../agent-skills.md) that run a pinned release offline.
- [Config-gate hooks](../config-gate.md), with the caveat above.
