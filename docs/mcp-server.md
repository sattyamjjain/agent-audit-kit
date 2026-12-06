# AgentAuditKit as an MCP server

`aak mcp serve` runs AgentAuditKit as a local MCP server over stdio, so your
assistant can check an MCP config, a hook, a skill or a package before it adds
one. It is offline and read-only by default: no tool reads the network, starts a
configured server, or writes a file unless you start the server with
`--allow-write`.

```bash
aak mcp serve                      # the root is CLAUDE_PROJECT_DIR, else the working directory
aak mcp serve --root /path/to/project
aak mcp tools                      # print the tools it lists, without starting it
```

## Tools

| Tool | What it does |
|---|---|
| `aak_scan_project` | Scan a project directory with agent-audit-kit and return finding counts by severity and the most severe findings, each with its rule id, file, line and a one-line fix. Runs offline and only reads files. |
| `aak_check_config` | Check one agent configuration file, such as an MCP server list, agent settings, a hook file, a skill, a plugin manifest or an instruction file, and report the findings for that file alone. Pass proposed content to check an edit before it is written. |
| `aak_vet_install` | Check a package or a launch command such as npx, uvx, pip install, npm install or docker run against the offline malicious-release and advisory feeds, and say whether to block, warn or allow it. The command is never run. |
| `aak_explain_rule` | Explain one agent-audit-kit rule by its id: what it detects, why it matters, how to fix it, what it does not detect, and the standards it maps to. |
| `aak_list_rules` | List agent-audit-kit rules filtered by category, severity or a text query, with each rule's id, title and severity. |
| `aak_suggest_fix` | Propose fixes for the findings in one file or a whole project without changing anything: a unified diff and its safety (safe: cannot change what runs; unsafe: can) where an automatic fix exists, and the written remediation where it does not. |
| `aak_pin_verify` | Compare the MCP tool definitions and server launch lines in this project with the pins recorded earlier, and report any tool or server that changed, appeared or disappeared. |
| `aak_feed_status` | Report which copy of each offline vulnerability and malicious-release feed agent-audit-kit reads, when it was built, and whether it is older than the staleness limit. Nothing is downloaded. |
| `aak_apply_fix` | Apply the safe automatic fixes (ones that cannot change what runs) for one rule in one file, writing only inside the project root, and return the diff that was applied; an unsafe fix is refused with the command the user runs to apply it. Listed only with `--allow-write`. |
| `aak_pin_write` | Record the current MCP tool definitions and server launch lines as pins for later comparison, replacing the existing pin file. Listed only with `--allow-write`. |

The server's instructions to the model read: "Local, offline security checks for
agent configuration. Use aak_check_config on a proposed edit to an MCP, hook, skill,
plugin or instruction file, and aak_vet_install on a package or launch command,
before adding it."

Each tool runs what an `aak` command runs, so a tool and its command never
disagree: `aak_scan_project` is `aak scan` with the project's
`.agent-audit-kit.yml` (rules, ignore paths, waivers, baseline, `include-advisory`) and the
`--format compact` report; `aak_check_config` is [`aak check-file`](check-file.md);
`aak_vet_install` is [`aak vet`](vet.md); `aak_suggest_fix` is
`aak fix --dry-run --unsafe-fixes --format json`; `aak_apply_fix` is `aak fix`, which
applies safe fixes only ([fix safety](fix.md)); `aak_pin_verify` is `aak verify`. A result is also
returned as text holding the same JSON, for clients older than structured output.

`aak_suggest_fix` gives each fix its own diff and its safety, and masks credential
values in it as every report does.
`aak_check_config` with `content` applies the project's committed waivers and
baseline but not `aak-ignore` comments in the proposed content, so an edit cannot
silence the findings on itself.

## Install

Pin the release, as for any MCP server (AAK's own rules report an unpinned
launch). Each snippet goes in the client's project config.
[`aak integrate HOST`](integrate.md) writes the entry into the right file for you
and merges it with the servers already there.

Claude Code:

```bash
claude mcp add --scope project agent-audit-kit -- uvx agent-audit-kit@0.6.39 mcp serve
```

Codex (`.codex/config.toml`, or `~/.codex/config.toml`):

```toml
[mcp_servers.agent-audit-kit]
command = "uvx"
args = ["agent-audit-kit@0.6.39", "mcp", "serve"]
```

VS Code (`.vscode/mcp.json`):

```json
{"servers": {"agent-audit-kit": {"type": "stdio", "command": "uvx", "args": ["agent-audit-kit@0.6.39", "mcp", "serve"]}}}
```

Cursor (`.cursor/mcp.json`), Gemini CLI (`.gemini/settings.json`) and Kiro
(`.kiro/settings/mcp.json`) take the same `mcpServers` map:

```json
{"mcpServers": {"agent-audit-kit": {"command": "uvx", "args": ["agent-audit-kit@0.6.39", "mcp", "serve"]}}}
```

OpenCode (`opencode.json`):

```json
{"mcp": {"agent-audit-kit": {"type": "local", "command": ["uvx", "agent-audit-kit@0.6.39", "mcp", "serve"], "enabled": true}}}
```

With Docker, mount the project read-only and pass its path inside the container:

```bash
docker run -i --rm -v "$PWD":/project:ro ghcr.io/sattyamjjain/agent-audit-kit:0.6.39 mcp serve --root /project
```

The MCP Registry entry is `io.github.sattyamjjain/agent-audit-kit`
(`integrations/mcp-registry/server.json` in the repository).

## Which directory it reads

The root is `--root`, else the `CLAUDE_PROJECT_DIR` environment variable, else the
directory the client starts the server in. Claude Code sets `CLAUDE_PROJECT_DIR`
to the project root in every stdio server's environment (its MCP documentation,
read 2026-12-07), plugin servers included, so no flag is needed there. Codex's
and Copilot's documentation did not say which directory they start a server in
when this page was written; if a scan finds the wrong files, pass `--root` with
the project's absolute path.

A host that loads the server from an [agent plugin](agent-plugin.md) in the Agent
Plugins format (Codex, Copilot CLI, VS Code, Grok Build, Kiro) starts it in the
plugin's own directory and names that directory in `PLUGIN_ROOT`, with no variable
for the project. Started that way, without `--root` or `CLAUDE_PROJECT_DIR`, the
server reads no project files: the tools that would (`aak_scan_project`,
`aak_check_config`, `aak_suggest_fix`, `aak_pin_verify`, `aak_vet_install` with a
`path`, and the two writing tools) answer with that reason instead of scanning the
plugin. Explaining and listing rules, vetting a command or package, and the feed
status still work.

## Security model

- Offline: no tool takes a network flag, the server-card fetch
  (`AAK_FETCH_SERVER_CARD_URL`) is off for every scan the server runs, and the
  server imports none of AAK's network modules. `--live` is not reachable from
  it, and no configured server is ever started.
- Read-only by default: the two writing tools exist only with `--allow-write`,
  and write through the same checks as `aak fix` (no symlink, FIFO or target
  outside the root).
- Root confinement: every `path` argument is resolved, symlinks followed, and must
  stay inside the root; `--allow-outside-root` lifts this.
  `include_user_config: true` (reading the agent configs in your home directory)
  needs `--allow-user-config`.
- Bounds: one message is at most 8 MiB, a batch is refused, JSON nested past 500
  levels is refused, and a result is at most `--max-result-bytes` (262,144 by
  default) of JSON; findings past it are counted in `omitted`, not listed.
- An unexpected error returns only its type to the client; the traceback goes to
  the server's stderr. `--log-level` sets what is logged there.

A long `aak_scan_project` on a large repository can outrun a client's tool
timeout; give it a `path` to scan part of the project.

## Protocol versions

| Version | How a client starts | What the server shows |
|---|---|---|
| 2026-07-28 | `server/discover`, then every request carries its version and capabilities in `params._meta` | `resultType`, `_meta` server info, `ttlMs` and `cacheScope` on `server/discover` and `tools/list`; tool `title`, `outputSchema`, `annotations`, `structuredContent` |
| 2025-11-25, 2025-06-18 | `initialize` | tool `title`, `outputSchema`, `annotations`, `structuredContent` |
| 2025-03-26 | `initialize` | `annotations`; no `title`, `outputSchema` or `structuredContent` |
| 2024-11-05 | `initialize` | name, description and input schema only |

A 2026-07-28 request without a version in `_meta`, before any `initialize`, gets
-32602; an unsupported version gets -32022 with the supported list in
`error.data.supported`. `initialize` with a version the server does not know
answers 2025-11-25. `ping` works in both eras.
