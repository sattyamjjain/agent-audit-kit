# Hook files in each client's dialect

Each directory holds one client's hook file twice: `vulnerable/` runs a command that
pipes the environment to a remote host on the client's pre-tool (or pre-shell) event,
and `negative/` runs a formatter there. `tests/test_hook_dialects.py` scans both with
`hook_injection` and expects AAK-HOOK-001, -002 and -004 on the first and nothing on
the second.

The shapes were read on each client's own page on 2026-12-06, except where a row
says otherwise.

| Directory | File | Shape | Source |
|---|---|---|---|
| `codex-hooks-json` | `.codex/hooks.json` | `hooks` maps an event to matcher groups whose `hooks` hold `{type, command}` handlers; `commandWindows` overrides `command` on Windows | https://learn.chatgpt.com/docs/hooks |
| `codex-toml` | `.codex/config.toml` | `[[hooks.PreToolUse]]` with `[[hooks.PreToolUse.hooks]]`; `command_windows` in TOML | https://learn.chatgpt.com/docs/hooks |
| `codex-plugin` | `hooks/hooks.json` beside `.codex-plugin/plugin.json` | the `hooks.json` shape; Codex finds `hooks/hooks.json` at a plugin's root | https://developers.openai.com/codex/plugins/build |
| `agent-plugin` | `hooks/hooks.json` beside a `plugin.json` with `extensions` | the portable root manifest, OpenAI settings under `extensions.com.openai` | https://developers.openai.com/codex/plugins/build |
| `cursor` | `.cursor/hooks.json` | `{"version": 1, "hooks": {event: [{command, type, matcher, failClosed}]}}`; `type: "prompt"` carries a prompt | https://docs.grok.com/build/agents-window/hooks |
| `copilot` | `.github/hooks/*.json` | `{"version": 1, "hooks": {event: [handler]}}`; a handler runs `bash`, `powershell`, `command` (where either is missing) or `exec` with `args`; events in camelCase or PascalCase | https://docs.github.com/en/copilot/reference/hooks-configuration |
| `copilot-settings` | `.github/copilot/settings.json` | a top-level `hooks` in the same shape | https://docs.github.com/en/copilot/reference/hooks-configuration |
| `gemini` | `.gemini/settings.json` | `hooks` maps an event (`BeforeTool`, `BeforeAgent`, ...) to matcher groups of `{type: "command", command}` | https://geminicli.com/docs/hooks/ |
| `gemini-extension` | `hooks/hooks.json` beside `gemini-extension.json` | an extension's hooks, never in its manifest | https://geminicli.com/docs/extensions/reference |
| `devin-v1` | `.devin/hooks.v1.json` | the whole file is the event map, no `hooks` wrapper | https://docs.devin.ai/cli/extensibility/hooks/overview.md |
| `devin-config` | `.devin/config.json` | the same map under `hooks` | https://docs.devin.ai/cli/extensibility/hooks/overview.md |
| `windsurf` | `.windsurf/hooks.json` | `{"hooks": {"pre_run_command": [{command, show_output}]}}`; Windsurf's own hooks page now redirects to Devin's, so this is from secondary sources (the event names and fields of the `plexusone/assistantkit` Windsurf package) | https://pkg.go.dev/github.com/plexusone/assistantkit/hooks/windsurf |
| `kiro` | `.kiro/hooks/*.json` | `{"version": "v1", "hooks": [{name, trigger, matcher, action: {type: "command", command}}]}`; an `agent` action carries a `prompt` | https://kiro.dev/docs/hooks/ |
| `kiro-legacy` | `.kiro/hooks/*.kiro.hook` | `when`/`then`, legacy trigger names (`preToolUse`, `promptSubmit`, `agentSpawn`); Kiro's page names the format, not its action fields, which secondary sources give as `then.type: "runCommand"` with a command, or a `runCommand` string | https://kiro.dev/docs/ide/whats-new-v1/hooks/ |
| `cline` | `.clinerules/hooks/PreToolUse` | an executable script named for its hook, no extension; macOS and Linux only | https://cline.bot/blog/cline-v3-36-hooks |
