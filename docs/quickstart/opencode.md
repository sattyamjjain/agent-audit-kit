# Quickstart: OpenCode

Scan what OpenCode loads from a project, then put AAK into OpenCode's MCP config.

## Scan the project

From the project root:

```bash
aak scan .
```

A CRITICAL finding fails the run (exit 1). `aak rule show <ID>` explains any finding
offline, and the [tutorial](../tutorials/first-scan.md) walks through one from report
to fix.

## What AAK reads

OpenCode reads its configuration from `opencode.json` or `opencode.jsonc` in the
project root or under `.opencode/`. The same file holds the MCP servers and the
permission rules, and AAK reads both.

<!-- quickstart-files client=opencode -->
| File | What it holds |
|---|---|
| `opencode.json` | MCP servers, and permissions |
| `opencode.jsonc` | MCP servers, and permissions |
| `.opencode/opencode.json` | MCP servers, and permissions |
| `.opencode/opencode.jsonc` | MCP servers, and permissions |
| `.opencode/agents/*.md` | subagents |
| `.opencode/agent/*.md` | subagents (the singular folder, which the agents page no longer names) |
| `.opencode/commands/*.md` | commands |
| `.opencode/command/*.md` | commands (legacy) |
<!-- /quickstart-files -->

Files several clients share are read too: `AGENTS.md`, every `SKILL.md`, and any
`*mcp*.json`. Your own `$XDG_CONFIG_HOME/opencode/opencode.json(c)` (by default
`~/.config/opencode/`, macOS and Linux) is read with `aak scan . --include-user-config`,
and `aak scan --machine` adds the machine-wide files (`/etc/opencode/opencode.json` on
Linux, `/Library/Application Support/opencode/opencode.json` on macOS and
`C:\ProgramData\opencode\opencode.json` on Windows) ([Discover and scan this machine](../discover.md)).
The [client table](../coverage/clients.md#opencode) lists every path.

## Put AAK into the project

```bash
aak integrate opencode --dry-run    # print the diffs, write nothing
aak integrate opencode              # write them
```

By default this adds AAK's MCP server to the `mcp` key of `opencode.json`, pinned to
one release, in OpenCode's own shape: `type: "local"`, one `command` list
(`uvx agent-audit-kit==<release> mcp serve`) and `enabled: true`. OpenCode has no JSON
hook file, so there are no config-gate hooks to write and the command says so.
`--with mcp,skills,instructions` adds the skills under `.agents/skills/` and a
one-line pointer block in `AGENTS.md`. A target file that does not parse as strict
JSON, such as one with comments or trailing commas, is never edited: the entry to add
by hand is printed instead. [Put AAK into a project](../integrate.md) has the details,
and `--uninstall` takes it all out.

## Inside OpenCode

- [The MCP server](../mcp-server.md#install): `aak mcp serve`, so the agent can check
  a config, a hook, a skill or a package before it adds one.
- [Agent Skills](../agent-skills.md) that run a pinned release offline.

There are no config-gate hooks for OpenCode: `aak integrate opencode` writes none
because OpenCode has no JSON hook file, and OpenCode is not one of the hosts
[`aak hook`](../config-gate.md) runs for.
