---
date: 2026-12-07
decided_by: Claude (session lead)
recorded_by: sattyamjjain
area: integrations
status: accepted
source: completeness build #47 (agent plugin), 7 Dec 2026; shipped in 0.7.0
---
When `aak mcp serve` starts with no `--root` and no `CLAUDE_PROJECT_DIR`, inside the folder
`PLUGIN_ROOT` names, its project tools refuse and say why: run the audit skill, or add the server to
the project's own MCP config with `--root`. Claude Code sets `CLAUDE_PROJECT_DIR`, so there the server
reads the project.

Why: hosts that read the Agent Plugins format (Codex, Copilot CLI, VS Code, Grok Build, Kiro) start a
plugin's stdio server in the plugin's own folder and give it no variable for the open project.
Scanning the working directory there would report the plugin's findings as the user's.
