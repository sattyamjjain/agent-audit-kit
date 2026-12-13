# The agent plugin

One plugin brings AgentAuditKit into Claude Code, Codex, Copilot CLI, VS Code,
Grok Build, Gemini CLI and Kiro. It packages what the other pages describe; nothing
in it is a second copy:

- the three [Agent Skills](agent-skills.md);
- the [MCP server](mcp-server.md), `aak mcp serve`, launched as the MCP Registry
  entry launches it;
- the [config-gate hooks](config-gate.md), rendered by the same code as `aak hook`'s
  host table;
- the [language server](editors.md), `aak inspect-ide --serve`, for Claude Code;
- an `aak-auditor` agent, for Claude Code and Copilot, that audits read-only through
  the MCP server.

## Install

The plugin is published as its own repository, `sattyamjjain/agent-audit-kit-plugin`,
whose root is the plugin. It is built from `integrations/plugin/` in this repository
at each release.

| Host | Install |
|---|---|
| Claude Code | `/plugin marketplace add sattyamjjain/agent-audit-kit-plugin`, then `/plugin install agent-audit-kit@agent-audit-kit` |
| Codex | `codex plugin marketplace add sattyamjjain/agent-audit-kit-plugin`, then `codex plugin add agent-audit-kit@agent-audit-kit` |
| Copilot CLI | `copilot plugin install sattyamjjain/agent-audit-kit-plugin` |
| VS Code | enable `chat.plugins.enabled`, then run Chat: Install Plugin from Source with `https://github.com/sattyamjjain/agent-audit-kit-plugin` |
| Grok Build | Dashboard, Plugins & MCPs, New marketplace, Import from a repository, with the repository URL |
| Gemini CLI | `gemini extensions install https://github.com/sattyamjjain/agent-audit-kit-plugin` |
| Kiro | Powers panel, import a power from a repository URL |

## What each host gets

| Host | Manifest it reads | Skills | MCP server | Hooks | Agent | Checked |
|---|---|---|---|---|---|---|
| Claude Code | `.claude-plugin/plugin.json` | yes | `.mcp.json` | `hosts/claude/hooks.json` | `hosts/claude/agents/aak-auditor.md` | `claude plugin validate --strict` (2.1.337) on the plugin and its marketplace; hook payloads captured in a real session |
| Codex | `plugin.json` | yes | `mcp.json`, reads no project | `hosts/codex/hooks.json` (`extensions."com.openai".hooks`), unverified | none | marketplace added, plugin installed and its MCP server listed by codex-cli 0.154.0 |
| Copilot CLI | `plugin.json` | yes | `mcp.json`, reads no project | `com.github.copilot/hooks/hooks.json`, unverified | `com.github.copilot/agents/aak-auditor.agent.md` | unverified |
| VS Code | `plugin.json` | yes | `mcp.json`, reads no project | unverified | unverified | unverified |
| Grok Build | `.cursor-plugin/plugin.json` or `plugin.json` | yes | `mcp.json`, reads no project | `hosts/cursor/hooks.json`, unverified | none | unverified |
| Gemini CLI | `gemini-extension.json` | yes | `gemini-extension.json` `mcpServers` | none | none | unverified |
| Kiro | `plugin.json` | yes | `mcp.json`, reads no project | none | none | unverified |

Unverified means written from that vendor's documentation and not yet run in that
host. Only Claude Code's hook payloads are captured from a real client
(`tests/fixtures/gate_payloads/provenance.json`); the other hosts' hook parsers read
the payload shape their documentation describes.

Grok Build documents both `.cursor-plugin/plugin.json` and the Agent Plugins
`plugin.json` without saying which wins when a plugin has both. Both name the same
skills and MCP server; only `.cursor-plugin/plugin.json` names the hooks. The
Claude Code agent sits outside `agents/` because Gemini CLI and Grok Build load
every file in a plugin's `agents/` directory. Gemini CLI's extension format has no
place for these hooks; [config-gate.md](config-gate.md) shows Gemini CLI's hook
entries for `.gemini/settings.json`.

### The MCP server outside Claude Code

Hosts that read the Agent Plugins format start a plugin's MCP server in the plugin's
own directory and give it no variable naming the open project. Started that way,
the server reads no project files and says so (see
[Which directory it reads](mcp-server.md#which-directory-it-reads)); explaining
rules, vetting a command or package and the feed status still work. The skills run
in the project from the assistant's shell, so they scan it in every host. Claude
Code names the project in `CLAUDE_PROJECT_DIR`, so there the server reads it.

## Offline

Every command the plugin starts is `uvx agent-audit-kit==<release>`, the release the
plugin was built with. uv downloads that release and its dependencies from your
package index (PyPI unless you configured another) once; later runs use uv's cache.
The per-edit hooks run `uvx --offline`. No check sends project files anywhere, and
nothing starts a server your configuration names. The
[network table](trust/data-handling.md) lists this download with AAK's other network uses.

You need [uv](https://docs.astral.sh/uv/). Without it, Claude Code blocks every edit
the hooks gate, because they fail closed (`onFailure: block`): install uv, or
disable the plugin's hooks with `/plugin` or `enabledPlugins`.

## What AAK reports about the plugin

`tests/test_plugin_dogfood.py` scans the plugin on every change: in place, copied
under each host's install directory, and with each hook file placed where its host
reads project hooks. It reports nothing at HIGH or CRITICAL. The MEDIUM and LOW
findings it does report, and why each stays, are listed in the plugin's
`README.md` and in `tests/fixtures/plugin_dogfood_expected.json`:

- AAK-MCP-005 (MEDIUM) on each MCP entry: the server is launched through `uvx`,
  and the rule reports every such launch, pinned or not.
- AAK-HOOK-004 (LOW) on each hook handler once installed: an inventory entry by
  design.

With `--include-advisory`, `aak scan` also lists AAK-MCP-ATTEST-001 (MEDIUM) on
each MCP entry: no attestation key is set, and an empty one added to silence the
rule would game it. It is an advisory-tier rule, a posture check that fires on
nearly every MCP config, so by default the scan counts it and leaves it out.

## How it is built

- `integrations/plugin/` is the source. `scripts/gen_plugin_files.py` renders the
  MCP entries (from `integrations/mcp-registry/server.json`'s PyPI package), the
  `.lsp.json` extension map (from `agent_audit_kit/ide/selectors.py`) and the four
  hook files (from `agent_audit_kit/integrate/hosts.py`); `--check` fails when one
  is stale. The manifests are written by hand.
- `scripts/sync_repo_metadata.py --write` moves every version pin and manifest
  version field at a release (`PLUGIN_VERSION_FIELDS`).
- `scripts/build_plugin_dist.py --out DIR` copies the tree for the plugin
  repository; `--target codex-directory` builds what OpenAI's plugin directory
  accepts, the portable core without hooks, since plugins with lifecycle hooks are
  not eligible for it. `--target codex-skills` keeps only the skills, `plugin.json`
  and the licence, and adds an icon, a short description and its own README: no
  hooks and no MCP server, because the public directory also leaves out a plugin
  that starts a local MCP server.
- The `agent-plugin.yml` workflow runs `skills-ref`, `claude plugin validate
  --strict` and the MCP Registry's `mcp-publisher validate` when the tree changes.
