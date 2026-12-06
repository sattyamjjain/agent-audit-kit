---
name: aak-explain-fix
description: Explain an agent-audit-kit finding and fix it. Shows what the rule detects and why, previews the automatic fix as a diff, applies it only when the user agrees, and re-checks the file. Use when the user asks about an AAK rule id such as AAK-MCP-001, or wants a finding from an agent-audit-kit scan fixed.
license: Apache-2.0
compatibility: Needs uv, or agent-audit-kit==0.6.39 installed and on PATH. Through uv the package is downloaded once, on first use; every check after that runs offline.
allowed-tools: Bash(uvx agent-audit-kit==0.6.39 rule show:*) Bash(uvx agent-audit-kit==0.6.39 check-file:*) Bash(uvx agent-audit-kit==0.6.39 fix --dry-run --diff:*) Bash(agent-audit-kit rule show:*) Bash(agent-audit-kit check-file:*) Bash(agent-audit-kit fix --dry-run --diff:*) Bash(agent-audit-kit --version) Read
metadata:
  aak-version: "0.6.39"
---

# Explain and fix a finding

Work on one finding at a time: its rule id (`ruleId`, such as AAK-MCP-001) and
its file. Take them from a scan's results, or ask the user. Run every command
from the project root. Below, RULE-ID and FILE stand for the two.

If `uvx` is not found and `agent-audit-kit --version` reports the version pinned
below, run each command with `agent-audit-kit` in place of
`uvx agent-audit-kit==0.6.39`. Otherwise tell the user what to install and stop.
Do not install anything yourself.

## Steps

1. Explain the rule:

   ```bash
   uvx agent-audit-kit==0.6.39 rule show RULE-ID
   ```

   Say what it detects and why it matters, how to fix it, and what it does not
   detect.

2. Check the file as it is now, to get the finding's line, evidence and `fix`:

   ```bash
   uvx agent-audit-kit==0.6.39 check-file FILE --format compact
   ```

3. Preview the automatic fix:

   ```bash
   uvx agent-audit-kit==0.6.39 fix --dry-run --diff --rule RULE-ID --file FILE
   ```

   It changes nothing. Show the diff it prints. When it prints that no fix
   applies, the rule has no automatic fix: describe the edit the remediation
   calls for instead.

4. Change the file only after the user says so. Either apply the automatic fix,
   which asks for permission:

   ```bash
   uvx agent-audit-kit==0.6.39 fix --rule RULE-ID --file FILE
   ```

   or make the edit by hand, following the remediation.

5. Run the check from step 2 again. Say whether the finding is gone, and report
   any new one.

When the agent-audit-kit MCP server is connected, its `aak_explain_rule`,
`aak_check_config` and `aak_suggest_fix` tools do steps 1 to 3 without a command.
