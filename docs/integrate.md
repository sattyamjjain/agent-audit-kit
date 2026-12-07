# Put AgentAuditKit into a project

`aak integrate` writes AgentAuditKit into the agent configuration a team commits:
the [MCP server](mcp-server.md) entry, the [config-gate hooks](config-gate.md), and,
when asked, the [Agent Skills](agent-skills.md), a one-line instruction pointer and
the [plugin](agent-plugin.md)'s `aak-auditor` agent. Everything it writes pins one
release, and `--uninstall` takes out exactly what it wrote.

```bash
aak integrate claude                            # the MCP entry and the hooks, in .
aak integrate claude,codex,cursor --dry-run     # print the diffs, write nothing
aak integrate codex --with mcp,hooks,skills,instructions --experimental-hooks
aak integrate claude --uninstall                # take it all out again
```

## What goes where

| Host | `mcp` | `hooks` | `skills` | `instructions` | `agent` |
|---|---|---|---|---|---|
| `claude` (Claude Code) | `.mcp.json` `mcpServers` | `.claude/settings.json` `hooks` | `.claude/skills/` | a block in `CLAUDE.md` | `.claude/agents/aak-auditor.md` |
| `codex` (OpenAI Codex) | `.codex/config.toml`, a managed block | `.codex/hooks.json` (unverified) | `.agents/skills/` | a block in `AGENTS.md` | none |
| `copilot` (GitHub Copilot) | `.vscode/mcp.json` `servers` | `.github/hooks/agent-audit-kit.json` (unverified) | `.github/skills/` | a block in `.github/copilot-instructions.md` | `.github/agents/aak-auditor.agent.md` |
| `cursor`, `grok-build` | `.cursor/mcp.json` | `.cursor/hooks.json` (unverified) | `.agents/skills/` | `.cursor/rules/agent-audit-kit.mdc` | none |
| `gemini` (Gemini CLI) | `.gemini/settings.json` `mcpServers` | `.gemini/settings.json` `hooks` (unverified) | `.agents/skills/` | a block in `GEMINI.md` | none |
| `kiro` | `.kiro/settings/mcp.json` | `.kiro/hooks/agent-audit-kit.json` (unverified) | `.kiro/skills/` | `.kiro/steering/agent-audit-kit.md` | none |
| `antigravity` | `.agents/mcp_config.json` | `.agents/hooks.json` (unverified) | `.agents/skills/` | a block in `AGENTS.md` | none |
| `opencode` | `opencode.json` `mcp` | none: OpenCode has no JSON hook file | `.agents/skills/` | a block in `AGENTS.md` | none |

The agent is the plugin's, which ships one for Claude Code and Copilot only. It works
through the MCP server's tools, so install it with `mcp`; Claude Code's copy names
the project server's tools (`mcp__agent-audit-kit__*`) where the plugin's names the
plugin server's.

`--with` picks the components; the default is `mcp,hooks`. The MCP entry runs
`uvx agent-audit-kit==X mcp serve`, and each hook runs
`uvx --offline agent-audit-kit==X hook <host> <event>`. `--pin VERSION` sets X (the
default is the release running the command), `--fail-on` and `--on-failure` go into
every hook command as they do for [`aak hook`](config-gate.md#settings), and
`--on-failure allow` also writes Claude Code's `onFailure: continue` and Cursor's
`failClosed: false`.

Codex runs a project's hooks only after you trust them: run `/hooks` in Codex once
they are written.

### Unverified hosts

Only Claude Code's hook input has been captured from a real client. For every other
host the gate reads the input the vendor's page describes, so its hooks are
`UNVERIFIED` ([why](config-gate.md#unverified-hosts)). `aak integrate` says so for
each such host, writes their hooks only with `--experimental-hooks`, and otherwise
leaves them out of the default and writes the MCP entry alone. Naming `--with hooks`
for such a host without the flag is refused (exit 2).

### The instruction pointer

`--with instructions` adds one sentence, written only when you ask for it:

```markdown
<!-- agent-audit-kit:begin -->
Before adding or changing an MCP server, hook, skill or plugin configuration in this repository, check it with the agent-audit-kit skill aak-vet-before-install or the aak_check_config tool.
<!-- agent-audit-kit:end -->
```

It is appended after a blank line to a shared instruction file, or written as a file
of its own for Cursor (a rule the agent pulls in when it needs it, `alwaysApply:
false`) and Kiro. It names no command and no URL and approves nothing, and AAK's
instruction-file rules report nothing on it ([AAK-AGENT-005](rules/AAK-AGENT-005.md)
exempts the two marker lines by their exact text). A second run leaves it as it is;
`--uninstall` takes the block and the blank line before it out again.

## Merging, never replacing

An existing file is edited in its own text: AAK's key goes after the last key of the
object it belongs in, in that object's layout (one line, or one key per line at the
file's own indent), and nothing else in the file changes. Hook handlers are appended
to each event's list, after the ones there. The result must read back as the old
file plus exactly AAK's entry, or nothing is written.

These are refused, and every refused file is named (exit 2):

- a file that does not parse, or that is not the shape its client reads (a server map
  that is not an object);
- a JSON file with comments or trailing commas, which is never edited: the entry to
  add by hand is printed instead (one already there as AAK would write it is left
  alone);
- a server named `agent-audit-kit` that `aak integrate` did not write;
- a Codex `mcp_servers` written as an inline table, which a later table cannot extend;
- a link, a FIFO or anything else that is not a regular file, a path that leads out
  of the project, a file over 1 MB or one that is not UTF-8.

A refusal anywhere leaves every file as it was: the whole change is worked out
before the first byte is written. Each file is then written as a new file moved into
place, through the writer `aak fix` uses, which refuses a link or a FIFO again at
that moment.

## The manifest and `--uninstall`

`.agent-audit-kit/integrations.json` records each entry written: its host,
component, file, place in the file and a hash of what was written. A re-run replaces
the entries it wrote before (a new `--pin`, other hook options) and writes the same
bytes when nothing changed. `--uninstall` removes an entry only while it still hashes
to what was written; an entry changed since is refused, and a hook handler that is no
longer there as written is left alone with a note. A file or directory the command
created is deleted once nothing of AAK's is left in it, so a project goes back to the
bytes it had. An entry two hosts share (the skills in `.agents/skills/`, the
`AGENTS.md` block) stays until the last of them is uninstalled. `--uninstall` with
`--with` removes only those components.

## Project files only

`aak integrate` writes into PATH (default `.`). When a file it would write is a
user's own configuration, such as `~/.gemini/settings.json` when PATH is your home
directory, or `~/.codex/AGENTS.md` when PATH is `~/.codex`, it prints the diff and
stops unless you add `--allow-user-config`.

## What a scan reports afterwards

On a project that `aak integrate` wrote into, AAK reports what any pinned MCP server
and hook draw: AAK-MCP-005 (a server launched through `uvx`) and AAK-HOOK-004 (the
hook inventory), nothing HIGH or CRITICAL, and nothing on the skills, the pointer or
the agent. AAK-MCP-ATTEST-001 fires on each MCP entry too; it is an
[advisory-tier rule](cli.md#advisory-findings), so the reports count it and list it
only with `--include-advisory`. `tests/test_integrate_dogfood.py` holds this for
every host.

### The MCP server allowlist

When the command creates `.claude/settings.json` beside a `.mcp.json`, the new file
names no MCP server allowlist, and AAK-TRUST-007 reports that (MEDIUM). The command
says so in one note and leaves it there: `enabledMcpjsonServers` decides which of the
project's servers Claude Code starts without asking, a trust decision that is yours,
not the installer's. To make it, list the servers you approve under
`enabledMcpjsonServers` in `.claude/settings.json`, or run
`aak fix --unsafe-fixes --rule AAK-TRUST-007`, which adds an empty list: no server
approved, so Claude Code asks for each one as before. A settings file that was there
already keeps whatever it said.
