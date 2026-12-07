# Quickstart: OpenAI Codex

Scan what Codex loads from a project, then put AAK inside Codex.

## Scan the project

From the project root:

```bash
aak scan .
```

A CRITICAL finding fails the run (exit 1). `aak rule show <ID>` explains any finding
offline, and the [tutorial](../tutorials/first-scan.md) walks through one from report
to fix.

## What AAK reads

Codex loads a project's `.codex/` files only once you trust the project. AAK reads
them either way.

<!-- quickstart-files client=openai-codex -->
| File | What it holds |
|---|---|
| `.codex/config.toml` | settings, MCP servers and hooks |
| `.codex/hooks.json` | hooks |
| `.codex/agents/*.toml` | subagents |
| `**/hooks/hooks.json` | a plugin's hooks |
| `.agents/plugins/marketplace.json` | plugin marketplace |
<!-- /quickstart-files -->

Files several clients share are read too, `AGENTS.md` among them, with every
`SKILL.md` and any `*mcp*.json`. Your own `config.toml` and `AGENTS.md` under
`$CODEX_HOME` (`~/.codex` by default) are read with
`aak scan . --include-user-config`, and `aak scan --machine` adds the machine-wide
hook file ([Discover and scan this machine](../discover.md)).
The [client table](../coverage/clients.md#openai-codex) lists every path.

## Put AAK into the project

```bash
aak integrate codex --dry-run     # print the diffs, write nothing
aak integrate codex               # write them
```

By default this writes AAK's MCP server into a managed block of `.codex/config.toml`,
pinned to one release. Codex's hook input has not been captured from a real client
yet, so the config-gate hooks are written only when you ask:

```bash
aak integrate codex --with mcp,hooks,skills,instructions --experimental-hooks
```

That adds `.codex/hooks.json`, the skills under `.agents/skills/` and a one-line
pointer in `AGENTS.md`. Codex runs a project's hooks only after you trust them, so
run `/hooks` in Codex once they are written. [Put AAK into a
project](../integrate.md) has the details, and `--uninstall` takes it all out.

## Inside Codex

- [The MCP server](../mcp-server.md#install): `aak mcp serve`, so the agent can check
  a config, a hook, a skill or a package before it adds one.
- [Agent Skills](../agent-skills.md) that run a pinned release offline.
- [Config-gate hooks](../config-gate.md), with the caveat above.
- [The agent plugin](../agent-plugin.md) installs them together:
  `codex plugin marketplace add sattyamjjain/agent-audit-kit-plugin`, then
  `codex plugin add agent-audit-kit@agent-audit-kit`.
