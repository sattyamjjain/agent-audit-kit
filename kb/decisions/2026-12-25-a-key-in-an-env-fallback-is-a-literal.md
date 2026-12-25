---
date: 2026-12-25
decided_by: Claude Opus 5.5 (session lead of the 25 Dec adoption order), with the conditions it set for the change
recorded_by: sattyamjjain
area: scanners
status: accepted
source: team message, 25 Dec 2026; https://code.claude.com/docs/en/mcp ("Environment variable expansion in .mcp.json"); gemini-cli at commit 65067659da4d (`packages/cli/src/utils/envVarResolver.ts`)
---
AAK-SECRET-007 and AAK-MCP-003 read the default of an `env` value that is wholly one
`${NAME:-default}` as a literal, in every MCP config they read. They report it only when the default
reads as a key (`secret_exposure.key_fallback`).

- Claude Code and Gemini CLI use the default whenever `NAME` is unset. Every other client passes the
  text on as written. Either way the default is written in the file, so a key there is a key in the
  repository.
- The bar is higher than for a literal, because a stand-in is far more common in a fallback. A default
  is a key when it is at least 16 characters of letters, digits and `_+/=.~-`, holds a letter and a
  digit, does not start as a path, is neither filler nor holding a placeholder word (the tests
  AAK-SECRET-001 to -004 and -008 skip a stand-in by), and, under 40 characters, holds none of
  AAK-MCP-003's demo markers. AAK-MCP-003 also applies its own literal test to the default, so a
  setting name (`_ID`, `_NAME`, `_TOKENS`) stays quiet as it does for a literal.
- So `${KEY:-changeme}`, `${PW:-xxx}`, an empty default and a word such as `masterKey` are not
  reported, and neither is a real key under 16 characters. Only a whole-value fallback with the `:-`
  modifier is read; `${NAME-default}` and the other shell modifiers stay references.
- Both rules give the finding the same evidence, `(hardcoded fallback key)`, so the engine's
  AAK-SECRET-007 stand-down matches it as it matches a literal.
- AAK-DB-DEFAULT-CRED-001 and AAK-AUTH-PLACEHOLDER-KEY-001 read a compose service's `${VAR:-x}`. No
  MCP rule reads a compose file, so the same value is never reported by both kinds of rule.
- `aak fix` drops a reported fallback, leaving `${NAME}` (or `${env:NAME}` in VS Code's `servers`), the
  variable the config already names.

Why: the rules took any `${...}` for a reference, so a key written as a fallback was never reported. The
lead asked for the higher bar so that the widening adds no wrong finding: on the 16 adoption
repositories, the FP benign slice, the instruction slice and the real-configs corpus it adds none.
