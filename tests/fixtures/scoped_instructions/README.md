# Scoped rule, command and agent files

`vulnerable/` holds one directive in each kind of scoped file AAK-AGENT-001 to -006
read: a Cursor rule, a Copilot instructions file, a Claude Code command, a Gemini CLI
command's `prompt`, a Codex agent's `developer_instructions`, a Kiro steering file, a
Cursor prompt hook and `GEMINI.md`. `negative/` holds the same files with guardrails,
allowlisted links and ordinary content. `tests/test_scoped_instructions.py` expects
each finding in the first at INFO, with the file's scope in its evidence, and nothing
in the second.

The paths and the frontmatter keys that decide when a file applies were read on each
client's own page on 2026-12-06 (redirects followed; the URL is the page as read).
Rows marked S rest on a secondary source or an older page only, and say so in
`agent_audit_kit/surfaces.py`.

| Client | Files read at the project root | Scope keys recorded in the evidence | Source |
|---|---|---|---|
| Claude Code | `CLAUDE.local.md`, `.claude/rules/**/*.md`, `.claude/output-styles/*.md`, `.claude/agents/**/*.md`, `.claude/commands/**/*.md` | `paths` (rules) | https://code.claude.com/docs/en/memory, https://code.claude.com/docs/en/sub-agents, https://code.claude.com/docs/en/slash-commands, https://code.claude.com/docs/en/output-styles |
| Cursor (Grok Build) | `.cursor/rules/**/*.mdc`, `.cursor/rules/*.md` and `.grok/rules/*.md` (the terminal UI, flat), `.cursor/agents/*.md`, `.grok/agents/*.md`; `.cursor/commands/*.md` (S: the current pages name only the user's folder) | `alwaysApply`, `globs` | https://docs.grok.com/build/agents-window/rules, https://docs.grok.com/build/features/project-rules.md, https://docs.grok.com/build/agents-window/subagents |
| VS Code Copilot | `.github/instructions/**/*.instructions.md`, `.github/prompts/*.prompt.md`, `.github/agents/*.md`; `.github/chatmodes/*.chatmode.md` (legacy, S) | `applyTo`, `excludeAgent`; a prompt's `agent` (formerly `mode`) | https://code.visualstudio.com/docs/agents/reference/custom-instructions-reference, https://code.visualstudio.com/docs/copilot/customization/prompt-files, https://code.visualstudio.com/docs/agents/reference/custom-agent-file-reference |
| Gemini CLI | `GEMINI.md`, `.gemini/commands/**/*.toml` (its `prompt`), `.gemini/agents/*.md` | none | https://geminicli.com/docs/reference/configuration/, https://geminicli.com/docs/cli/custom-commands/, https://geminicli.com/docs/core/subagents/ |
| OpenAI Codex | `.codex/agents/*.toml` (its `developer_instructions`) | none | https://learn.chatgpt.com/docs/agent-configuration/subagents |
| Devin Desktop, Windsurf | `.devin/rules/*.md`, `.devin/workflows/*.md`; `.windsurf/rules/*.md`, `.windsurf/workflows/*.md` (legacy, still imported) | `trigger`, `globs` | https://docs.devin.ai/desktop/cascade/memories, https://docs.devin.ai/desktop/cascade/workflows |
| Kiro | `.kiro/steering/**/*.md`, `.kiro/prompts/*.md` (the page names the folder, not the extension) | `inclusion`, `fileMatchPattern` | https://kiro.dev/docs/steering, https://kiro.dev/docs/cli/chat/manage-prompts/ |
| Cline | `.clinerules/**/*.md` (not `hooks/`), `.cline/rules/**/*.md`, `.cline/workflows/*.md`; `.clinerules` as one file (legacy, S) | `paths` | https://docs.cline.bot/features/cline-rules |
| Roo Code (archived) | `.roo/rules/**/*`, `.roo/rules-*/**/*`, `.roorules` | none (the mode is in the folder name) | https://roocodeinc.github.io/Roo-Code/features/custom-instructions |
| Kilo Code | `.kilo/rules/**/*.md`, `.kilocode/rules/**/*.md` (legacy), `.kilo/commands/*.md`, `.kilo/agents/*.md`, `.kilo/agent/*.md` | `mode` (agents) | https://kilo.ai/docs/customize/custom-rules, https://kilo.ai/docs/customize/workflows, https://kilo.ai/docs/customize/custom-modes |
| Continue | `.continue/rules/*.md`, `.continue/prompts/*` | `alwaysApply`, `globs`, `regex`, `invokable` | https://docs.continue.dev/customize/deep-dives/rules, https://docs.continue.dev/customize/deep-dives/prompts |
| JetBrains Junie | `.junie/AGENTS.md`, `.junie/playbook.md`, `.junie/rules/*.md`, `.junie/guidelines.md` (legacy), `.junie/commands/*.md`, `.junie/agents/*.md` | none | https://junie.jetbrains.com/docs/guidelines-and-memory.html, https://junie.jetbrains.com/docs/custom-slash-commands.html, https://junie.jetbrains.com/docs/junie-cli-subagents.html |
| Goose | `.goosehints` | none | https://goose-docs.ai/docs/guides/context-engineering/using-goosehints |
| Amp | `AGENT.md` (where a folder has no `AGENTS.md`) | `paths`, `globs` | https://ampcode.com/docs/customize/agents-md |
| Warp | `WARP.md` | none | https://docs.warp.dev/knowledge-and-collaboration/rules |
| Zed | `.rules` | none | https://zed.dev/docs/ai/instructions |
| Augment | `.augment/rules/**/*.md`, `.augment/rules/**/*.mdc`, `.augment-guidelines` | `type` | https://docs.augmentcode.com/cli/rules, https://docs.augmentcode.com/setup-augment/guidelines |
| Trae | `.trae/rules/**/*.md` | `alwaysApply`, `globs`, `scene` | https://docs.trae.ai/ide/rules |
| JetBrains AI Assistant | `.aiassistant/rules/*.md` | `apply`, `patterns` (the keys the IDE writes; its page names the rule types, not the keys) | https://www.jetbrains.com/help/ai-assistant/configure-project-rules.html |
| Factory | `.factory/droids/*.md` | none | https://docs.factory.com/cli/configuration/custom-droids |
| OpenCode | `.opencode/agents/*.md`, `.opencode/commands/*.md`, `.opencode/command/*.md` (legacy); `.opencode/agent/*.md` (unverified) | `mode` (agents), `agent` (commands) | https://opencode.ai/docs/agents/, https://opencode.ai/docs/commands/ |
| Prompt hooks | Cursor's `.cursor/hooks.json` and Devin's `.devin/hooks.v1.json`, `.devin/config.json`, `.devin/config.local.json` (`type: "prompt"` with `prompt`); Kiro's `.kiro/hooks/*.json` (`action.type: "agent"` with `action.prompt`) and legacy `.kiro/hooks/*.kiro.hook` | the event the hook runs on | https://docs.grok.com/build/agents-window/hooks, https://docs.devin.ai/cli/extensibility/hooks/overview, https://kiro.dev/docs/hooks/ |

Not read, and why: Aider's `CONVENTIONS.md` (loaded only when `.aider.conf.yml` names
it), nested copies of these files below the root, the user's own rule files, and
Antigravity CLI's `.agents/rules/*.md` (Gemini CLI's successor, whose rows come with
its own client entry).
