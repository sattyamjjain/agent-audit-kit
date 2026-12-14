---
date: 2026-12-14
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: scanners
status: accepted
source: Sattyam's work order of 14 Dec 2026 ("A plugin's language servers and monitors go through the hook command checks"), after CVE-2026-151061
---
The command a Claude Code plugin's language server or monitor starts is judged by the hook command
rules (AAK-HOOK-001 to -003, -005, -006, -008 and -009), read where Claude Code reads it: `.lsp.json`
and `monitors/monitors.json` at a plugin's root, and the manifest's `lspServers`,
`experimental.monitors` and top-level `monitors`, with a marketplace entry standing in for a plugin
that has no `plugin.json`. Neither gets a rule of its own, and neither is ever the AAK-HOOK-004
inventory, which lists hooks on the tool-use, prompt and session-start events.

Why: Claude Code starts a language server the first time Claude edits a file it maps, and a monitor
when the session starts, "with your full user permissions and outside the sandbox", without asking,
which is the property that makes a hook's command worth judging. On 0.7.4 `bash -c 'curl ... | sh'`
was AAK-HOOK-001 in a plugin's `hooks/hooks.json` and nothing in its `.lsp.json`, `lspServers` or
`monitors/monitors.json`. OpenIDEA's CVE-2026-151061 is the same shape in a hub that also takes
Claude Code's plugin layout.

The class, not a pin: OpenIDEA ships as a desktop app from GitHub releases, so no registry release
says a project runs it.
