---
date: 2026-12-25
decided_by: Claude Opus 5.5 (session lead of the 25 Dec adoption order), its scope taken from Gemini CLI's source
recorded_by: sattyamjjain
area: scanners
status: accepted
source: team message, 25 Dec 2026; gemini-cli at commit 65067659da4d (`packages/cli/src/utils/envVarResolver.ts`, `packages/cli/src/config/extension-manager.ts`, `packages/cli/src/config/settings.ts`, `packages/core/src/tools/mcp-client.ts`)
---
AAK-SECRET-007 and AAK-MCP-003 treat an `env` value that is wholly one bare `$NAME` (a letter or `_`,
then letters, digits and `_`) as a reference in Gemini CLI's `settings.json` and in a
`gemini-extension.json`. In every other file they treat it as a literal.

- Gemini CLI resolves `$NAME`, `${NAME}` and `${NAME:-default}` in every string of both files when it
  loads them. It resolves each server's `env` values a second time, with dotenv-expand, when it starts
  the server. So a value of `$NAME` there passes the variable on, and holds no secret.
- The instruction named `gemini-extension.json` alone, "unless the source says otherwise". The source
  resolves `settings.json` in the same way, so both Gemini files get this reading.
- No other client's file changes. A bare `$NAME` stays a literal there until that client's own source
  or docs show it resolves one.
- Only the whole value counts, as with `${...}`. The name pattern is dotenv-expand's, so an unset
  `$9NAME` reaches the server as written and is still reported.

Why: in the adoption repositories, a value of this kind in a Gemini extension was reported as a hard-coded
secret, and the client resolves it. Extending the reading to clients whose source does not resolve bare
`$NAME` would hide real literals that start with `$`.
