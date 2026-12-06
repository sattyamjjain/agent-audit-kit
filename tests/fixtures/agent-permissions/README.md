# Client settings that approve without asking

Fixtures for `agent_audit_kit/scanners/agent_permissions.py` and
`_permission_dialects.py` (AAK-PERM-AUTOAPPROVE-001 and -002), read by
`tests/test_agent_permissions.py`. Each key was checked on 2026-12-06 against the
client's own pages and, where they leave a scope unstated, its settings registry or
source:

## VS Code

| Key | Workspace file | User file | Source |
|---|---|---|---|
| `chat.tools.global.autoApprove` | not honoured: registered `APPLICATION_MACHINE` since 1.104 | honoured ("turn on ... in User settings") | https://code.visualstudio.com/docs/agents/run/approvals; `chat.shared.contribution.ts` and VS Code 1.104's `constants.ts` |
| `chat.tools.autoApprove` | honoured by 1.99 to 1.102 (no scope); 1.103 made it `APPLICATION_MACHINE`; 1.104 renamed it | legacy (1.99 to 1.103) | VS Code 1.99.0 to 1.104.0 `chat.contribution.ts` |
| `chat.defaultConfiguration` (`approvals: manual \| assisted \| allowAll`) | not stated by the pages; no scope in the registry | honoured | https://code.visualstudio.com/docs/copilot/reference/copilot-settings |
| `chat.permissions.default` (`default \| autoApprove \| autopilot`) | the deprecated Local harness only, removed February 2027 | same | https://code.visualstudio.com/docs/agents/run/approvals |
| `github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions` | not stated; the extension's manifest declares no scope | honoured | https://code.visualstudio.com/docs/copilot/reference/copilot-settings |
| `chat.tools.terminal.autoApprove` (prefix or `/regex/` keys, `true` or `{approve, matchCommandLine}`) | Copilot sessions read it from User settings only; the Local harness reads a workspace's | honoured | https://code.visualstudio.com/docs/agents/run/approvals |
| `chat.tools.terminal.enableAutoApprove` | false turns the rules off | same | same page |
| `chat.tools.edits.autoApprove` (default approves `**/*` except sensitive files) | `APPLICATION` scope in the current registry; no scope through 1.112 | honoured | registry; https://code.visualstudio.com/docs/copilot/reference/copilot-settings |
| `chat.tools.urls.autoApprove` (default approves two VS Code URLs) | not stated; no scope in the registry | honoured | same |

## The other clients

| Client | Key | What the page says | Scope | Page |
|---|---|---|---|---|
| OpenCode | `permissions`: an ordered list of `{action, resource, effect: allow \| ask \| deny}` | "The last matching rule wins"; "If no rule matches, OpenCode uses ask", but every agent starts from a base policy whose first rule allows `*` on `*`; actions `shell`, `edit` (write and patch too), `webfetch`, `<server>_<tool>` and more; per agent `agents.<id>.permissions`, appended | project `opencode.json(c)` and `.opencode/opencode.json(c)`; no trust step stated | https://opencode.ai/docs/permissions, https://opencode.ai/docs/config |
| OpenCode | `permission` (V1): `"allow"`, or per tool an effect or a pattern map (`bash: {"git *": "allow"}`); `agent.<name>.permission` | "The V1 config format remains supported"; "Most permissions default to "allow"" | same files | https://opencode.ai/docs/migrate-v1, https://opencode.ai/v1/docs/permissions |
| Cursor | `.cursor/permissions.json`: `terminalAllowlist` (command prefixes; `npm:install*` splits off an arguments glob), `mcpAllowlist` (`server:tool`, `*` for any part; an entry without `:` is ignored), `autoRun` (prose for the Auto-review classifier) | the per-user and per-repo files are concatenated; it applies only in the Auto-review, Allowlist and Run Everything run modes. Forum reports (secondary) say the per-repo file is not loaded | project and `~/.cursor/permissions.json` | https://docs.grok.com/build/agents-window/reference/permissions (cursor.com/docs redirects there) |
| Cursor CLI (legacy `cursor-agent`) | `.cursor/cli.json` `permissions.allow`: `Shell(cmd)`, `Read(glob)`, `Write(glob)`, `WebFetch(domain)`, `Mcp(server:tool)`; deny beats allow | "Only permissions can be configured at the project level"; current pages call it the legacy CLI | project and `~/.cursor/cli-config.json` | archived copies of https://cursor.com/docs/cli/reference/permissions and `/configuration` (secondary) |
| Kiro | each server's `autoApprove` in `.kiro/settings/mcp.json` | "Tool names to auto-approve without prompting (use "*" to auto-approve all tools)"; until a workspace is trusted Kiro asks before every MCP tool call, even when `autoApprove` allows it | workspace and user files, merged | https://kiro.dev/docs/mcp/configuration/, https://kiro.dev/docs/permissions/ |
| Roo Code | each server's `alwaysAllow` in `.roo/mcp.json` | "An array of tool names from this server to automatically approve"; `*` is not documented; repository archived 2026-05-15 | project and the global `mcp_settings.json` | https://roocodeinc.github.io/Roo-Code/features/mcp/using-mcp-in-roo |
| Cline | each server's `autoApprove` in `cline_mcp_settings.json` | MCP settings live under `~/.cline/data/settings/`; no project MCP file is documented; `*` is not documented | user only | https://docs.cline.bot/mcp/configuring-mcp-servers, https://docs.cline.bot/getting-started/config |
| Gemini CLI | a server's `trust`; `tools.allowed`; `general.defaultApprovalMode` (`default \| auto_edit \| plan`) | `trust` "bypass[es] all tool call confirmations", but not in an extension; `tools.allowed`: "Tool names that bypass the confirmation dialog"; a bare `run_shell_command` is a wildcard; "YOLO mode ... can only be enabled via command line" | project `.gemini/settings.json` after folder trust, user `~/.gemini/settings.json` | https://geminicli.com/docs/reference/configuration/, https://geminicli.com/docs/extensions/reference, https://geminicli.com/docs/cli/trusted-folders/ |
| Zed | `agent.tool_permissions`: `default` (`confirm \| allow \| deny`), `tools.<tool>.{default, always_allow, ...}` with regex patterns, `mcp:<server>:<tool>` names; older `agent.always_allow_tool_actions` (before v0.224.0) | the pages leave the scope unstated; Zed's source parses a project's `.zed/settings.json` as `ProjectSettingsContent`, which has no `agent` field | user settings | https://zed.dev/docs/ai/tool-permissions; `crates/settings_content/src/project.rs` (secondary) |
| Amp | `amp.dangerouslyAllowAll` | "Amp ignores these settings in workspace settings ... `amp.dangerouslyAllowAll` ..."; current Amp "does not ask for approval before running tools" | user settings | https://ampcode.com/docs/cli/settings, https://ampcode.com/docs/tools |
| GitHub Copilot CLI | `defaultPermissionMode` (`manual \| assisted \| allow-all`), `allowedUrls` | "allow-all to grant broad permissions equivalent to --allow-all"; a repository's settings take a fixed list of keys, and neither of these | user `~/.copilot/settings.json` | https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference |

AAK-AGENT-TRUST-003 reads `.gemini/settings.json` as text and reports a
`"trust": true` there, so a server's `trust` in that file is left to it.

## Projects

- `workspace/`: the threat note's VS Code probe with its neighbours, in JSONC: the
  legacy key (MEDIUM), `allowAll` (HIGH, scope unstated), terminal rules that run
  anything (MEDIUM) and named ones (LOW), an edit pattern (LOW) and a URL (MEDIUM).
- `global-workspace/`: `chat.tools.global.autoApprove` in a workspace file: nothing.
- `terminal-off/`: terminal rules with `enableAutoApprove` false: nothing.
- `workspace-file/`: a `*.code-workspace` file's `settings`.
- `nested/`: the legacy key written as nested objects.
- `clean/`: approvals left on or restated defaults: nothing.
- `opencode/`: OpenCode rules: the shell on every resource (HIGH), an edit pattern
  and an MCP tool (MEDIUM), an agent's own list (MEDIUM); `read` is not judged.
- `opencode-asks/`: allows a later `* * ask` takes back: nothing.
- `opencode-v1/`: the older `permission` object and an agent's bare `"allow"`.
- `cursor/`: Cursor's allowlists: shells and `*:*` (HIGH), named prefixes, the
  literal `*` and named tools (MEDIUM); `autoRun` and an entry without `:` unread.
- `cursor-cli/`: the legacy CLI's tokens, one level lower; `Read(...)` not judged.
- `kiro/`: one finding per server: a named tool, `*`, a shell tool beside a named
  one, and a disabled server (nothing).
- `roo/`: Roo Code's `alwaysAllow`; its `*` names no tool.
- `gemini/`: Gemini CLI's `tools.allowed` and `auto_edit`; the server's `trust` is
  AAK-AGENT-TRUST-003's.

The user files (GitHub Copilot, Gemini CLI, Cline, Zed, Amp) are written by the
tests below a fake home, where `surfaces.expand` puts them on each OS.
