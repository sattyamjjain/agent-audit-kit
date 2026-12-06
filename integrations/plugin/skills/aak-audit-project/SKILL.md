---
name: aak-audit-project
description: Audit this repository's agent setup for security problems, offline. Covers MCP server configs, agent settings, hooks, skills, plugins and instruction files such as CLAUDE.md and AGENTS.md. Use when asked to check, audit or review agent or MCP configuration, or before committing changes to it.
license: Apache-2.0
compatibility: Needs uv, or agent-audit-kit==0.6.39 installed and on PATH. Through uv the package is downloaded once, on first use; every check after that runs offline.
allowed-tools: Bash(uvx agent-audit-kit==0.6.39 scan . --format compact --severity medium) Bash(agent-audit-kit scan . --format compact --severity medium) Bash(agent-audit-kit --version) Read
metadata:
  aak-version: "0.6.39"
---

# Audit the project's agent setup

AgentAuditKit (AAK) is a static scanner for agent and MCP configuration. This
skill runs it over the project and reports what it finds. The scan only reads
files: it starts no server and changes nothing.

## Steps

1. From the project root, run:

   ```bash
   uvx agent-audit-kit==0.6.39 scan . --format compact --severity medium
   ```

   If `uvx` is not found, run `agent-audit-kit --version`. When it reports the
   version pinned above, run the same scan through it:

   ```bash
   agent-audit-kit scan . --format compact --severity medium
   ```

   Otherwise tell the user to install uv, or agent-audit-kit at the pinned
   version, and stop. Do not install anything yourself.

2. The scan prints one JSON object. Exit code 1 means a finding reached the
   failure threshold or the scan was incomplete, and the JSON is still printed
   in full; exit code 2 is an error, explained on stderr.
   [reading-results.md](references/reading-results.md) describes every key.

3. Read `counts`, `findings` and `notes`. Report the findings grouped by rule
   (`byRule` lists each rule and its count), the most severe rule first. For
   each finding give its `severity`, `ruleId`, `file` and `line`, the `title`,
   and the `fix` sentence. The `docs` link explains the rule in full.

4. If `complete` is false, say the scan was incomplete and quote its note: a
   scanner failed or refused a file, so a clean result there is not clean.
   Quote the other `notes` too (findings counted below the severity floor,
   suppressed findings, a stale feed).

5. If `omitted` is above zero, say how many more findings were not listed.
   `counts` holds the totals at every severity.

6. Offer the `aak-explain-fix` skill to explain or fix any finding. Do not edit
   files unless the user asks.

If no finding is listed and `complete` is true, say that AAK found nothing at
MEDIUM or above, and that this covers its rules only.

When the agent-audit-kit MCP server is connected, its `aak_scan_project` tool
returns the same JSON; call it instead of running the command.
