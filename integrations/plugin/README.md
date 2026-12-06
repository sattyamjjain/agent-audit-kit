# AgentAuditKit plugin

One plugin that runs [AgentAuditKit](https://github.com/sattyamjjain/agent-audit-kit)
(AAK) inside your assistant. AAK is a static security scanner for agent
configuration: MCP server lists, agent settings, hooks, skills, plugins and
instruction files such as `CLAUDE.md` and `AGENTS.md`. The plugin bundles:

- three Agent Skills: audit the project, vet a package or server before it is added,
  explain and fix a finding;
- AAK's MCP server (`aak mcp serve`), whose tools scan, check one file, vet an
  install and explain a rule;
- config-gate hooks that deny an agent's edit to an agent config file when the edit
  adds a HIGH or CRITICAL finding;
- the language server (`aak inspect-ide --serve`), for editors that take one;
- an `aak-auditor` agent that audits read-only through the MCP server.

This repository is built from `integrations/plugin/` in the AgentAuditKit repository
at each release. Report problems there.

## Offline

Everything the plugin starts runs `uvx agent-audit-kit==<release>`, the release this
plugin was built with. uv downloads that release from PyPI once; every run after that
uses uv's cache, and the per-edit hooks run with `--offline`. No check sends your
files anywhere, and nothing starts a server your config names. You need
[uv](https://docs.astral.sh/uv/).

Without uv, Claude Code's gated edits are blocked, because the hooks fail closed:
install uv, or disable the plugin's hooks.

## Install

| Host | Install |
|---|---|
| Claude Code | `/plugin marketplace add sattyamjjain/agent-audit-kit-plugin`, then `/plugin install agent-audit-kit@agent-audit-kit` |
| Codex | `codex plugin marketplace add sattyamjjain/agent-audit-kit-plugin`, then `codex plugin add agent-audit-kit@agent-audit-kit` |
| Copilot CLI | `copilot plugin install sattyamjjain/agent-audit-kit-plugin` |
| VS Code | enable `chat.plugins.enabled`, then run Chat: Install Plugin from Source with `https://github.com/sattyamjjain/agent-audit-kit-plugin` |
| Grok Build | Dashboard, Plugins & MCPs, New marketplace, Import from a repository, with the URL above |
| Gemini CLI | `gemini extensions install https://github.com/sattyamjjain/agent-audit-kit-plugin` |
| Kiro | Powers panel, import a power from a repository URL, with the URL above |

Claude Code's manifests pass `claude plugin validate --strict`, and its hooks were
tested in a real session. Codex reads the marketplace, installs the plugin and lists
its MCP server. Every other host's manifest, and every hook file but Claude Code's,
is written from that vendor's documentation and has not been run in that host yet:
treat those as unverified. Each host's details are on the
[plugin page](https://sattyamjjain.github.io/agent-audit-kit/docs/agent-plugin/).

Hosts that read the Agent Plugins format (Codex, Copilot CLI, VS Code, Grok Build,
Kiro) start a plugin's MCP server in the plugin's own directory and do not tell it
which project is open. There the server's project tools say so instead of scanning
the plugin; the skills, which run in the project, give the same results.

## What AAK reports about this plugin

AAK scans its own plugin on every change. It reports nothing at HIGH or CRITICAL,
and these at MEDIUM and LOW, each left in place on purpose:

| Rule | Severity | Where | Why it stays |
|---|---|---|---|
| AAK-MCP-005 | MEDIUM | `.mcp.json`, `mcp.json`, `gemini-extension.json` | The server is launched through uvx, which downloads a package; AAK reports every such launch, pinned or not. |
| AAK-HOOK-004 | LOW | each hook file, once installed where its host reads hooks | An inventory entry for every hook handler, by design. |

`aak scan --include-advisory` also lists this one. It comes from an advisory-tier
rule, a posture check that fires on nearly every MCP config, so `aak scan` only
counts it by default:

| Rule | Severity | Where | Why it stays |
|---|---|---|---|
| AAK-MCP-ATTEST-001 | MEDIUM | `.mcp.json`, `mcp.json`, `gemini-extension.json` | No attestation key is set; adding an empty one to silence the rule would game it. |

## License

Apache-2.0, the same as AgentAuditKit. See `LICENSE`.
